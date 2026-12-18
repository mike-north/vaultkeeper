/**
 * VaultKeeper main class — wires together all vaultkeeper subsystems.
 */

import * as crypto from 'node:crypto'
import * as path from 'node:path'
import { Buffer } from 'node:buffer'
import type {
  VaultConfig,
  VaultClaims,
  VaultResponse,
  FetchRequest,
  ExecRequest,
  ExecResult,
  SecretAccessor,
  PreflightResult,
  TrustTier,
  SignRequest,
  SignResult,
  VerifyRequest,
  SigningAlgorithm,
  SigningPublicKey,
} from './types.js'
import { loadConfig, getDefaultConfigDir } from './config.js'
import { KeyManager } from './keys/manager.js'
import {
  checkKeyState,
  initializeKeyState,
  loadKeyState,
  mutateKeyManager,
  reloadKeyState,
  statKeyState,
} from './keys/storage.js'
import type { KeyStateFingerprint } from './keys/storage.js'
import { BackendRegistry } from './backend/registry.js'
import { useKeeperCustody } from './backend/keeper-custody.js'
import { isSigningBackend } from './backend/types.js'
import type {
  SecretBackend,
  SigningBackend,
  BackendCapabilities,
  PresenceOperation,
} from './backend/types.js'
import { createToken, decryptToken, extractKid, validateClaims } from './jwe/index.js'
import { tokenExpiryTime } from './jwe/expiry-clock.js'
import { verifyTrustPending, commitTrust } from './identity/trust.js'
import { hashExecutable } from './identity/hash.js'
import { loadManifest, updateManifest, addTrustedHash, isTrusted } from './identity/manifest.js'
import {
  CapabilityToken,
  createCapabilityToken,
  createSigningCapabilityToken,
  releaseCapabilitySecret,
  requireSigningCapabilityClaims,
  validateCapabilityToken,
  isSigningClaims,
} from './identity/session.js'
import { delegatedFetch } from './access/delegated-fetch.js'
import { delegatedExec } from './access/delegated-exec.js'
import { createSecretAccessor } from './access/controlled-direct.js'
import { prepareKeeperSecret } from './access/keeper-secret.js'
import { verifyDetachedJws } from './access/jws.js'
import { runDoctor } from './doctor/runner.js'
import type { RunDoctorOptions } from './doctor/runner.js'
import {
  AuthorizationDeniedError,
  FiniteUseTokenError,
  IdentityMismatchError,
  ExecutableTrustRequiredError,
  BackendUnavailableError,
  VaultError,
  KeyRevokedError,
  SigningNotSupportedError,
  NotCapableError,
} from './errors.js'

/**
 * Map of named secrets to their capability tokens.
 *
 * Use with `exec()` or `fetch()` to inject multiple secrets into a single
 * request. Each key becomes the name referenced in `{{secret:name}}`
 * placeholders.
 *
 * @example
 * ```ts
 * const { token: apiToken } = await vault.authorize(apiJwe)
 * const { token: dbToken } = await vault.authorize(dbJwe)
 *
 * await vault.exec(
 *   { apiKey: apiToken, dbPass: dbToken },
 *   { command: 'deploy', env: { API_KEY: '{{secret:apiKey}}', DB: '{{secret:dbPass}}' } },
 * )
 * ```
 *
 * @public
 */
export type SecretTokenMap = Record<string, CapabilityToken>

/** Policy restrictions applied while authorizing a secret token.
 *
 * @public
 */
export interface AuthorizeOptions {
  /** Refuse tokens with a use limit without consuming a use. Defaults to false. */
  requireUnlimitedUse?: boolean | undefined
}

/**
 * Builds a minimal built-in config used when {@link VaultKeeperOptions.backend}
 * is supplied without {@link VaultKeeperOptions.config}. Mirrors the defaults a
 * hand-assembled test config would use (short-lived tokens, dev-mode trust),
 * so an injected backend never requires a config file on disk or a
 * hand-assembled {@link VaultConfig}.
 *
 * Returns a fresh object on every call — `VaultKeeper` mutates `#config` in
 * place (e.g. `setDevelopmentMode()`), so a shared constant would let
 * separate `init()` calls corrupt each other's state.
 */
function createDefaultInjectedBackendConfig(): VaultConfig {
  return {
    version: 1,
    backends: [],
    keyRotation: { gracePeriodDays: 7 },
    defaults: { ttlMinutes: 60, trustTier: 3 },
  }
}

/**
 * Options for initializing VaultKeeper.
 *
 * @remarks
 * When neither `config` nor a config file (at `configDir`) is present, and
 * {@link VaultKeeperOptions.backend} is not set, the active backend falls back
 * to the safe zero-config default resolved by {@link defaultBackendType} — the
 * `file` backend, on every platform, so a missing config never silently
 * targets the real OS credential store. Inspect
 * {@link VaultKeeper.activeBackendType} after `init()` to confirm which backend
 * a given instance resolved to. To use the OS-native store instead, opt in via
 * an explicit config, or `vaultkeeper config init --backend <type>` from the
 * separate `@vaultkeeper/cli` package (see {@link platformNativeBackendType}).
 * When `backend` is set instead, see that option's own JSDoc for the fallback
 * config used in its place.
 *
 * @public
 */
export interface VaultKeeperOptions {
  /** Override the directory for configuration, key state, and keeper audit records. */
  configDir?: string | undefined
  /** Supply config directly, skipping file load. */
  config?: VaultConfig | undefined
  /**
   * Inject a {@link SecretBackend} instance directly, bypassing the global
   * {@link BackendRegistry} and `config.backends` resolution entirely.
   *
   * This is the primary hook for tests and embedders that want to store and
   * retrieve secrets without registering a backend globally or hand
   * assembling a full {@link VaultConfig}. When set, this backend instance is
   * used for every `store()`/`retrieve()`/`setup()` call.
   *
   * **Precedence with `config`/`configDir`:**
   * - `backend` always wins over the backend that `config.backends` (or the
   *   config loaded from `configDir`) would otherwise resolve — the
   *   `backends` array is never consulted when `backend` is set.
   * - Other config fields (`keyRotation`, `defaults`, `developmentMode`)
   *   still come from `config`, or from the config loaded from `configDir`,
   *   when either is provided.
   * - If `backend` is set and `config` is omitted, a minimal built-in
   *   default config is used instead of loading one from `configDir` — so a
   *   caller with an injected backend can initialize without constructing a
   *   {@link VaultConfig} or accessing disk. Keeper-governed custody operations
   *   still record their decisions under `configDir`.
   */
  backend?: SecretBackend | undefined
  /** Skip the doctor preflight check. */
  skipDoctor?: boolean | undefined
  /**
   * Permit key publication when a macOS staging ACL cannot be cleared.
   * Defaults to false. Each affected write warns that other users may be able to read the key.
   */
  dangerouslySkipAclCheck?: boolean | undefined
}

/**
 * Options common to every backend-touching operation that can be gated on a
 * fresh, per-use human presence action.
 *
 * @remarks
 * When `requirePresencePerUse` is `true`, the operation refuses — with a
 * {@link NotCapableError}, before any credential, session, or device is touched
 * — unless the active backend's configured instance advertises
 * {@link BackendCapabilities.presencePerUse}. When the backend is capable, the
 * operation proceeds through the backend's ordinary path, which (by the meaning
 * of the capability) forces a distinct fresh human action for this specific
 * call; a cached or session-unlocked state can never satisfy it. Capabilities
 * are queried fresh on every call and never cached across operations.
 *
 * @public
 */
export interface PresenceRequirementOptions {
  /**
   * Require the active backend to force a fresh, per-use human presence action
   * for this operation. Defaults to `false` (no presence requirement).
   */
  requirePresencePerUse?: boolean | undefined
}

/**
 * Options for {@link VaultKeeper.setup} that are independent of the mandatory
 * executable-trust choice. Intersected with that choice to form
 * {@link SetupOptions}.
 *
 * @public
 */
export interface SetupOptionsBase extends PresenceRequirementOptions {
  /** TTL in minutes for the JWE. */
  ttlMinutes?: number | undefined
  /** Usage limit (null for unlimited). */
  useLimit?: number | null | undefined
  /** Trust tier override. */
  trustTier?: TrustTier | undefined
  /** Backend type to use. */
  backendType?: string | undefined
}

/**
 * Options for the setup operation.
 *
 * @remarks
 * The executable-trust choice is **mandatory and mutually exclusive**, and the
 * type system enforces it: `SetupOptions` is {@link SetupOptionsBase}
 * intersected with a choice of **exactly one** of `executablePath` (run
 * trust-on-first-use verification — the production choice) or `skipTrust: true`
 * (deliberately skip verification — development only). An options object with
 * **neither** field, or with **both**, fails to typecheck; and because
 * {@link VaultKeeper.setup}'s options argument is required, `vault.setup('NAME')`
 * and `vault.setup('NAME', {})` are compile-time type errors rather than
 * runtime-only failures. {@link ExecutableTrustRequiredError} remains a runtime
 * backstop for callers without static typing (e.g. plain JavaScript), and is
 * still thrown if `executablePath` is the retired legacy `'dev'` sentinel.
 *
 * @public
 */
export type SetupOptions = SetupOptionsBase &
  (
    | {
        /**
         * Path to the calling executable, used to bind the minted token to that
         * executable's identity. `setup()` runs trust-on-first-use (TOFU)
         * verification: the file is hashed (SHA-384) and checked against the
         * local trust manifest. This is the safe, production choice.
         *
         * A path registered via `setDevelopmentMode` is still exempted from
         * hashing (the established development-mode allowlist); any other path
         * is verified. Mutually exclusive with `skipTrust`.
         *
         * **Rebuild caveat:** for a compiled or bundled entry point the file's
         * hash changes on every rebuild, so binding to a dev build target (e.g.
         * `process.argv[1]`) makes the next `setup()` after a recompile throw
         * `IdentityMismatchError`. In production point this at a **stable**
         * artifact — a released binary, or `process.execPath` to trust the Node
         * runtime; for a frequently-rebuilt local caller you want to keep
         * verifying, use `setDevelopmentMode` instead.
         */
        executablePath: string
        skipTrust?: never
      }
    | {
        /**
         * Development-only escape hatch: skip executable-trust (TOFU)
         * verification. The minted token carries no executable identity binding.
         *
         * **Security warning:** a token minted with `skipTrust: true` is not
         * bound to any calling executable, so any process that obtains the JWE
         * can redeem it. Use this only in local development or tests — never in
         * production. Prefer `executablePath` so executable trust is actually
         * enforced. Mutually exclusive with `executablePath`.
         */
        skipTrust: true
        executablePath?: never
      }
  )

/**
 * Loose trust-choice shape accepted by the internal resolver. Unlike the public
 * {@link SetupOptions} discriminated union, both fields are independently
 * optional here so the runtime mutual-exclusion / missing-choice backstops stay
 * reachable for untyped (plain-JavaScript) callers.
 */
interface TrustChoiceInput extends SetupOptionsBase {
  executablePath?: string | undefined
  skipTrust?: boolean | undefined
}

/**
 * Trust status of an executable, as recorded in the trust-on-first-use (TOFU)
 * trust manifest.
 *
 * Returned by {@link VaultKeeper.approveExecutable} and
 * {@link VaultKeeper.checkExecutableTrust}.
 *
 * @public
 */
export interface ExecutableTrustStatus {
  /**
   * Whether the executable's current hash is approved in the trust manifest.
   * When `false`, callers must obtain approval (e.g. an interactive prompt)
   * before granting secret access.
   */
  trusted: boolean
  /** SHA-384 hex digest of the executable's current contents. */
  hash: string
  /**
   * `true` when the executable is already known to the manifest but its
   * current hash does not match any approved value — a TOFU conflict. A
   * conflicting executable is never trusted; callers must re-approve or deny.
   */
  hashMismatch: boolean
  /**
   * Hashes recorded as approved for this executable in the trust manifest, in
   * approval order (empty when the executable has never been approved). When
   * {@link ExecutableTrustStatus.hashMismatch} is `true`, these are the prior
   * approved values that {@link ExecutableTrustStatus.hash} no longer matches;
   * the last element is the most recently approved hash.
   */
  approvedHashes: readonly string[]
  /** Human-readable description of how trust was (or was not) established. */
  reason: string
}

/**
 * The **built-in** backend type identifiers known to implement the signing
 * contract ({@link SigningBackend}). Surfaced on {@link SigningNotSupportedError}
 * so a caller on a non-signing backend is pointed at a built-in that works.
 * Deliberately a static list of built-ins — a consumer's own registered
 * SigningBackend is not surveyed here (that would mean instantiating every
 * registered backend on an error path).
 */
const BUILTIN_SIGNING_BACKENDS = ['file'] as const

/**
 * Human-readable guidance naming the kinds of backends that can satisfy a
 * presence-per-use requirement. Surfaced in {@link NotCapableError} messages so
 * a caller whose configured backend cannot provide the guarantee is pointed at
 * ones that can. Deliberately describes qualifying *configurations* (not a fixed
 * type list), since the capability is per configured instance — a custom
 * backend may also qualify.
 */
const PRESENCE_PER_USE_QUALIFYING_BACKENDS =
  'A qualifying backend forces a distinct, fresh human action per operation — ' +
  'e.g. a YubiKey slot with a touch-per-operation policy or a gpg smartcard with ' +
  'touch-to-sign (both cover every operation), or 1Password in per-access mode ' +
  '(which enforces presence for reads only today, not writes). Switch to (or ' +
  'reconfigure) such a backend, or drop the presence requirement.'

/** Successful authorizations against a single finite-use JTI. */
interface UsageRecord {
  count: number
  expiresAt: number
}

/** Volatile finite-use accounting shared by vaults using this loaded module. */
const usageCounts = new Map<string, UsageRecord>()
const USAGE_MAP_MAX_SIZE = 10_000

/** Lower bound on tracked deadlines, so denied admissions skip scans until reclamation is possible. */
let nextUsageExpiry = Number.POSITIVE_INFINITY

/** Clears process-local finite-use accounting for test isolation. @internal */
export function clearUsageCounts(): void {
  usageCounts.clear()
  nextUsageExpiry = Number.POSITIVE_INFINITY
}

/**
 * Main entry point for vaultkeeper. Orchestrates backends, keys, JWE tokens,
 * identity verification, and access patterns.
 *
 * @public
 */
export class VaultKeeper {
  /** Binds in-process capabilities to this instance, even when vaults share storage or configuration. */
  readonly #capabilityOwner = Symbol('VaultKeeper capability owner')
  readonly #config: VaultConfig
  readonly #keyManager: KeyManager
  /** Metadata sampled before reading the keys currently installed in the manager. */
  #keyFingerprint: KeyStateFingerprint | undefined
  /** Serialize reads and writes on this manager, including use of its zeroized-on-reload keys. */
  #keyOperations: Promise<void> = Promise.resolve()
  readonly #configDir: string
  /**
   * Whether key material is persisted to (and reloaded from) `#configDir`.
   * Enabled only when the vault operates against a real on-disk config — i.e.
   * neither `config` nor `backend` was injected in-process (see
   * {@link VaultKeeper.init}). Injected-config/backend instances keep keys
   * purely in memory so tests and embedders stay hermetic.
   */
  readonly #persistKeys: boolean
  /** The caller's explicit policy for key state and built-in backend writes. */
  readonly #dangerouslySkipAclCheck: boolean
  #backend: SecretBackend | undefined
  /**
   * Whether {@link #backend} was injected via `init({ backend })` rather than
   * lazily resolved from `#config.backends`. Distinguishes the two so that
   * {@link activeBackendType} reports the injected instance directly instead of
   * consulting the (empty) config backend list. Stays correct after a lazy
   * resolution populates {@link #backend} in the config-driven path.
   */
  readonly #backendInjected: boolean

  private constructor(
    config: VaultConfig,
    keyManager: KeyManager,
    configDir: string,
    persistKeys: boolean,
    dangerouslySkipAclCheck: boolean,
    backend?: SecretBackend,
  ) {
    this.#config = config
    this.#keyManager = keyManager
    this.#configDir = configDir
    this.#persistKeys = persistKeys
    this.#dangerouslySkipAclCheck = dangerouslySkipAclCheck
    this.#backend = backend
    this.#backendInjected = backend !== undefined
  }

  /**
   * Initialize a new VaultKeeper instance.
   * Runs doctor checks (unless skipped), loads config, and sets up the key manager.
   *
   * The configured secret backend is resolved lazily on first use, not during
   * `init()`. Trust-only operations (e.g. {@link VaultKeeper.approveExecutable},
   * {@link VaultKeeper.checkExecutableTrust}) therefore succeed even when the
   * configured backend or plugin is unavailable or unregistered; a
   * misconfigured backend surfaces only when a secret operation is invoked.
   */
  static async init(options?: VaultKeeperOptions): Promise<VaultKeeper> {
    const configDir = options?.configDir ?? getDefaultConfigDir()
    const dangerouslySkipAclCheck = options?.dangerouslySkipAclCheck === true
    const config =
      options?.config ??
      (options?.backend !== undefined
        ? createDefaultInjectedBackendConfig()
        : await loadConfig(configDir))

    if (options?.skipDoctor !== true) {
      const doctorResult = await runDoctor({ backends: config.backends })
      if (!doctorResult.ready) {
        throw new VaultError(`System not ready: ${doctorResult.nextSteps.join('; ')}`)
      }
    }

    // Persist key material to disk only when operating against a real on-disk
    // config directory. When either `config` or `backend` is injected, the
    // caller is assembling the vault in-process (tests, embedders), so keys stay
    // in memory and never touch the config dir.
    const persistKeys = options?.config === undefined && options?.backend === undefined

    const keyManager = new KeyManager()
    let fingerprint: KeyStateFingerprint | undefined
    if (persistKeys) {
      fingerprint = await statKeyState(configDir)
      const loaded = await loadKeyState(configDir)
      if (loaded !== undefined) {
        keyManager.hydrate(loaded)
      } else {
        await keyManager.init()
        const candidate = keyManager.snapshot()
        let adopted = false
        try {
          const winner = await initializeKeyState(configDir, candidate, dangerouslySkipAclCheck)
          adopted = winner === candidate
          if (!adopted) keyManager.hydrate(winner)
        } finally {
          if (!adopted) candidate.current.key.fill(0)
        }
        // Initial publication may have raced with another publisher. Establish
        // a baseline from a sample taken before a settled read of the winner.
        fingerprint = await checkKeyState(configDir)
        keyManager.hydrate(await reloadKeyState(configDir))
      }
    } else {
      await keyManager.init()
    }

    const vault = new VaultKeeper(
      config,
      keyManager,
      configDir,
      persistKeys,
      dangerouslySkipAclCheck,
      options?.backend,
    )
    vault.#keyFingerprint = fingerprint
    return vault
  }

  /**
   * Run doctor checks without full initialization.
   *
   * When called without arguments, uses conservative platform defaults —
   * all platform-native dependency checks are treated as required. Pass
   * `{ backends }` to scope checks to only the backends you plan to use.
   *
   * @param options - Optional doctor options (e.g. `{ backends }` to scope checks).
   */
  static async doctor(options?: RunDoctorOptions): Promise<PreflightResult> {
    return runDoctor(options)
  }

  /**
   * The type identifier of the active backend — the first enabled backend in
   * the resolved configuration (the one `store()`, `delete()`, and `setup()`
   * operate on).
   *
   * @remarks
   * This is a pure, side-effect-free view of the resolved configuration: it
   * reads the type of the first enabled backend without instantiating the
   * backend or requiring it to be registered or healthy. Reading it therefore
   * never throws for an unavailable or unregistered backend — unlike a secret
   * operation — so it is safe to call purely to introspect an instance.
   *
   * When a backend was injected via `init({ backend })`, config-based
   * resolution is bypassed entirely and this reports the injected instance's
   * declared `type` (see {@link SecretBackend}) — or the stable sentinel
   * `'custom'` if it declares an empty type. It never throws in the injected
   * path.
   *
   * Use it to confirm which backend an instance resolved to, especially when
   * no config file exists and the safe zero-config default applies (see
   * {@link defaultBackendType}). With no config this reads `file` on every
   * platform, so secret operations never silently target the real OS
   * credential store; opt into the native store (see
   * {@link platformNativeBackendType}) via explicit config to change this.
   *
   * @throws A {@link BackendUnavailableError} only when the configuration has
   * no enabled backend at all (a configuration error, not a backend fault).
   * This can only happen in the config-driven path; an injected backend never
   * throws here.
   *
   * @public
   */
  get activeBackendType(): string {
    if (this.#backendInjected && this.#backend !== undefined) {
      // An injected backend wins over config resolution (see init()); report
      // its declared type, falling back to a stable sentinel if it declares none.
      return VaultKeeper.#resolveBackendTypeHint(this.#backend.type)
    }
    const firstEnabled = this.#config.backends.find((b) => b.enabled)
    if (firstEnabled === undefined) {
      throw new BackendUnavailableError(
        'No enabled backends configured',
        'none-enabled',
        this.#config.backends.map((b) => b.type),
      )
    }
    return firstEnabled.type
  }

  /**
   * Report the {@link BackendCapabilities} of the active backend's configured
   * instance — the same backend {@link VaultKeeper.store}, {@link VaultKeeper.setup},
   * and {@link VaultKeeper.sign} operate on.
   *
   * @remarks
   * Unlike the pure {@link VaultKeeper.activeBackendType} getter, this resolves
   * (instantiates) the backend, because capabilities are a property of the
   * configured instance, not of the type. The answer reflects configured/live
   * state — e.g. a YubiKey slot's touch policy or 1Password's access mode — and
   * a backend that does not implement {@link PresenceCapableBackend} reports the
   * safe default (`{ presencePerUse: false }`).
   * Reading this never triggers a human-presence prompt.
   *
   * @returns The active backend instance's capabilities.
   * @throws A {@link BackendUnavailableError} if no backend is enabled or the
   *   configured backend cannot be built.
   * @throws {@link AuthorizationDeniedError} If the keeper cannot record the probe.
   * @public
   */
  async getActiveBackendCapabilities(): Promise<BackendCapabilities> {
    return useKeeperCustody(this.#requireBackend(), this.#configDir, (custody) =>
      custody.getCapabilities(),
    )
  }

  /**
   * Store a secret in the configured backend.
   *
   * The keeper records its decision before the active backend receives the
   * write. If a secret with the same name already exists, it is overwritten.
   *
   * @param name - Identifier for the secret. Must not contain `':'` — that
   *   character is reserved for the internal `signing-key:` namespace, so a
   *   secret name can never collide with a signing key.
   * @param value - The secret value to store.
   * @param options - Optional {@link PresenceRequirementOptions}. When
   *   `requirePresencePerUse` is set, the store is refused with a
   *   {@link NotCapableError} before the backend is touched unless the active
   *   backend forces a fresh per-use human action.
   * @throws {VaultError} If `name` is empty or contains `':'`.
   * @throws {@link NotCapableError} If `options.requirePresencePerUse` is set
   *   and the active backend is not presence-per-use capable.
   * @throws {@link AuthorizationDeniedError} If the keeper cannot record the decision.
   * @public
   */
  async store(name: string, value: string, options?: PresenceRequirementOptions): Promise<void> {
    VaultKeeper.#validateName(name, 'secret')
    const backend = this.#requireBackend()
    const bytes = Buffer.from(value, 'utf16le')
    try {
      await useKeeperCustody(backend, this.#configDir, (custody) =>
        custody.store(name, bytes, options?.requirePresencePerUse === true),
      )
    } finally {
      bytes.fill(0)
    }
  }

  /**
   * Delete a secret from the configured backend.
   *
   * The keeper records its decision before the active backend receives the
   * deletion.
   *
   * @param name - Identifier for the secret to delete.
   * @param options - Optional {@link PresenceRequirementOptions}. When
   *   `requirePresencePerUse` is set, the delete is refused with a
   *   {@link NotCapableError} before the backend is touched unless the active
   *   backend forces a fresh per-use human action.
   * @throws {@link NotCapableError} If `options.requirePresencePerUse` is set
   *   and the active backend is not presence-per-use capable.
   * @throws {@link AuthorizationDeniedError} If the keeper cannot record the decision.
   * @public
   */
  async delete(name: string, options?: PresenceRequirementOptions): Promise<void> {
    // Permissive: a legacy secret whose name contains ':' must remain deletable.
    VaultKeeper.#validateName(name, 'secret', false)
    await useKeeperCustody(this.#requireBackend(), this.#configDir, (custody) =>
      custody.delete(name, options?.requirePresencePerUse === true),
    )
  }

  /**
   * Check whether a secret exists in the active backend, without retrieving
   * its value, minting a token, or touching the TOFU trust manifest.
   *
   * @remarks
   * This is a lightweight precondition check intended to run before any
   * interactive or trust-gating logic (e.g. `exec`'s caller-approval prompt),
   * so a nonexistent secret is reported immediately and unambiguously instead
   * of being masked by an unrelated approval failure — see issue #69.
   *
   * @param name - Identifier for the secret.
   * @returns `true` if the secret exists, `false` otherwise.
   * @throws {@link AuthorizationDeniedError} If the keeper cannot record the probe.
   * @public
   */
  async secretExists(name: string): Promise<boolean> {
    // Permissive: a legacy secret whose name contains ':' must remain checkable.
    VaultKeeper.#validateName(name, 'secret', false)
    return useKeeperCustody(this.#requireBackend(), this.#configDir, (custody) =>
      custody.exists(name),
    )
  }

  /**
   * Read a stored secret from the backend and mint a JWE token that encapsulates it.
   *
   * @remarks
   * `setup()` requires an explicit executable-trust decision — it has no
   * default and never silently skips verification. Pass `executablePath` (the
   * calling executable's real path) to run trust-on-first-use verification, or
   * `skipTrust: true` to deliberately skip it in development. The {@link SetupOptions}
   * type enforces this choice at compile time (exactly one, and the options
   * argument is required); {@link ExecutableTrustRequiredError} is the runtime
   * backstop for untyped callers.
   *
   * **Seeing a compile error here?** A bare `vault.setup('NAME')` or
   * `vault.setup('NAME', {})` fails to typecheck (e.g. TS2554 "Expected 2
   * arguments, but got 1" or TS2345 "Argument … is not assignable") precisely
   * because the mandatory trust choice is missing. The fix is to add **exactly
   * one** of `executablePath: '<path>'` (verify the caller — production) or
   * `skipTrust: true` (skip verification — development only). Supplying both
   * fails to typecheck for the same reason.
   *
   * A vault using persisted token keys checks for published key changes before
   * minting. If the check or reload fails, setup refuses to issue a token.
   *
   * @example
   * ```ts
   * // Production: bind the token to a STABLE executable so a swapped binary is
   * // rejected. Point executablePath at a released binary, or process.execPath
   * // to trust the Node runtime. Do NOT use process.argv[1] for a compiled entry
   * // point — its hash changes on every rebuild, so the next setup() after a
   * // recompile throws IdentityMismatchError (use setDevelopmentMode or
   * // skipTrust for a frequently-rebuilt local caller).
   * const jwe = await vault.setup('MY_API_KEY', { executablePath: '/usr/local/bin/my-tool' })
   *
   * // Local development: skip verification so rebuilds don't reject the caller.
   * const devJwe = await vault.setup('MY_API_KEY', { skipTrust: true })
   * ```
   *
   * @param secretName - Identifier for the secret. Must not contain `':'` (the
   *   reserved `signing-key:` namespace separator).
   * @param options - Setup options; must carry exactly one of `executablePath`
   *   or `skipTrust: true`
   * @returns Compact JWE string
   * @throws {VaultError} If `secretName` is empty or contains `':'`.
   * @throws {@link ExecutableTrustRequiredError} If neither `executablePath`
   *   nor `skipTrust: true` is provided, if both are, or if `executablePath` is
   *   the retired legacy `'dev'` opt-out sentinel (use `skipTrust: true`).
   * @throws {@link IdentityMismatchError} If `executablePath`'s current hash no
   *   longer matches a previously approved value (TOFU conflict).
   * @throws {@link AuthorizationDeniedError} If the keeper cannot record the
   *   custody read decision or release.
   * @throws {@link FilesystemError} If the persisted token key store cannot be
   *   checked or read, if `executablePath` cannot be read or hashed
   *   for verification, or the trust manifest cannot be read or written while
   *   recording the executable.
   * @throws {@link DecryptionError} If changed token keys cannot be authenticated
   *   or decoded.
   */
  async setup(secretName: string, options: SetupOptions): Promise<string> {
    VaultKeeper.#validateName(secretName, 'secret')
    const backend = this.#requireBackend()

    // Resolve (and validate) the executable-trust choice first — before reading
    // any option field or touching the backend — so a malformed call fails fast
    // without a secret read. This also guards the runtime backstop: an untyped
    // (plain-JavaScript) caller can pass `undefined` despite the required type,
    // and this call throws ExecutableTrustRequiredError instead of dereferencing
    // `undefined`. Past this point `options` is guaranteed present.
    //
    // This only *verifies* trust; a first-encounter (TOFU) or Sigstore hash is
    // staged, not written yet. The manifest write is deferred via
    // `commitExecutableTrust` until the whole operation succeeds below — see
    // issue #148 (a failed setup() must never durably pre-seed TOFU trust).
    const { exeIdentity, commit: commitExecutableTrust } =
      await this.#resolveExecutableIdentity(options)

    // Enforce a presence-per-use requirement before the backend secret read
    // below — an unsatisfiable requirement fails fast with a NotCapableError
    // without ever touching a credential/session. This runs after the trust
    // resolution above (which throws for a missing choice), so `options` is
    // guaranteed present here and no credential has been touched yet. The
    // operation is 'read' — setup reads the stored secret to mint a token.
    await this.#enforcePresenceRequirement(
      backend,
      secretName,
      'read',
      options.requirePresencePerUse,
    )

    const ttlMinutes = options.ttlMinutes ?? this.#config.defaults.ttlMinutes
    const trustTier = options.trustTier ?? this.#config.defaults.trustTier
    const useLimit = options.useLimit ?? null

    const { secretValue, backendType } = await useKeeperCustody(
      backend,
      this.#configDir,
      async (custody, getBackendType) => {
        const bytes = await custody.retrieve(secretName)
        try {
          return {
            secretValue: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString(
              'utf16le',
            ),
            backendType: VaultKeeper.#resolveBackendTypeHint(getBackendType(), options.backendType),
          }
        } finally {
          bytes.fill(0)
        }
      },
    )

    // Keep minted issue times at whole-second precision, as in native tokens.
    const now = Math.floor(tokenExpiryTime())
    const claims: VaultClaims = {
      jti: crypto.randomUUID(),
      exp: now + ttlMinutes * 60,
      iat: now,
      sub: secretName,
      exe: exeIdentity,
      use: useLimit,
      tid: trustTier,
      bkd: backendType,
      val: secretValue,
      ref: secretName,
    }

    const token = await this.#withFreshTokenKeys(() => {
      const currentKey = this.#keyManager.getCurrentKey()
      return createToken(currentKey.key, claims, { kid: currentKey.id })
    })

    // Only now that the secret was retrieved and the token minted does a
    // first-encounter (or Sigstore) trust decision become a durable manifest
    // write. A failure anywhere above (e.g. SecretNotFoundError) leaves the
    // trust manifest untouched.
    await commitExecutableTrust()

    return token
  }

  /**
   * Decrypt a JWE, validate claims, verify executable identity, and return
   * an opaque CapabilityToken.
   *
   * @remarks
   * Vault instances using the same loaded TypeScript module share in-memory
   * accounting for up to 10,000 finite-use tokens. A tracked budget is retained
   * through expiry. At capacity, a first finite-use authorization requires
   * an expired entry to reclaim. Unlimited-use tokens need no entry.
   * JWE redemption and capability use share an expiry clock that advances with
   * elapsed time during a backward wall-clock adjustment. Expired tokens stay
   * expired, and newly issued tokens continue to age.
   * Each process maintains its own accounting.
   * A vault using persisted token keys checks for published key changes before
   * accepting a token. An unreadable store causes authorization to fail.
   *
   * @param jwe - Compact JWE string from setup()
   * @param options - Optional restrictions on the accepted token.
   * @returns Object containing an opaque {@link CapabilityToken} for use with
   *   this vault instance's fetch/exec/getSecret, and a {@link VaultResponse}
   *   describing key status.
   *   When the JWE was decrypted with a non-current key,
   *   `vaultResponse.rotatedJwt` contains a re-encrypted JWE for the current key.
   * @throws {@link AuthorizationDeniedError} If a new finite-use budget cannot
   *   be tracked because all accounting entries are still live.
   * @throws {@link FiniteUseTokenError} If unlimited use is required and the token has a use limit.
   */
  async authorize(
    jwe: string,
    options: AuthorizeOptions = {},
  ): Promise<{ token: CapabilityToken; vaultResponse: VaultResponse }> {
    const kid = extractKid(jwe)
    const { claims, vaultResponse, release } = await this.#withFreshTokenKeys(async () => {
      const { claims, keyStatus } = await this.#decryptWithKeyResolution(jwe, kid)
      // Callers that cannot enforce a shared budget must reject before accounting
      // or returning any capability, including when a previous key needs refresh.
      if (options.requireUnlimitedUse === true && claims.use !== null) {
        throw new FiniteUseTokenError()
      }
      const vaultResponse: VaultResponse = { keyStatus }
      if (keyStatus === 'previous') {
        // Refresh can fail without returning a capability, so charge only after it succeeds.
        validateClaims(claims, usageCounts.get(claims.jti)?.count)
        const currentKey = this.#keyManager.getCurrentKey()
        vaultResponse.rotatedJwt = await createToken(currentKey.key, claims, { kid: currentKey.id })
      }
      const release =
        claims.kty === 'signing-key'
          ? undefined
          : await prepareKeeperSecret(this.#configDir, jwe, claims)
      return { claims, vaultResponse, release }
    })

    // Recheck after any refresh. Validation and accounting share a time snapshot
    // and run without yielding, so concurrent callers share one budget.
    const now = tokenExpiryTime()
    const jti = claims.jti
    const usage = usageCounts.get(jti)
    const currentCount = usage?.count ?? 0
    validateClaims(claims, currentCount, now)

    if (claims.use !== null) {
      if (usage === undefined && usageCounts.size >= USAGE_MAP_MAX_SIZE) {
        if (nextUsageExpiry <= now) {
          nextUsageExpiry = Number.POSITIVE_INFINITY
          for (const [trackedJti, record] of usageCounts) {
            if (record.expiresAt <= now) {
              usageCounts.delete(trackedJti)
            } else {
              nextUsageExpiry = Math.min(nextUsageExpiry, record.expiresAt)
            }
          }
        }
        if (usageCounts.size >= USAGE_MAP_MAX_SIZE) {
          throw new AuthorizationDeniedError(
            'Cannot safely admit a finite-use token while live usage accounting is at capacity',
          )
        }
      }

      const expiresAt = Math.max(usage?.expiresAt ?? claims.exp, claims.exp)
      usageCounts.set(jti, { count: currentCount + 1, expiresAt })
      nextUsageExpiry = Math.min(nextUsageExpiry, expiresAt)
    }

    return {
      token: createCapabilityToken(claims, this.#capabilityOwner, release),
      vaultResponse,
    }
  }

  /**
   * Execute a delegated HTTP fetch, injecting secrets from the token(s).
   *
   * **Single token:** every `{{secret}}` placeholder in `request.url`,
   * `request.headers`, and `request.body` is replaced with the secret value.
   *
   * **Token map ({@link SecretTokenMap}):** every `{{secret:name}}` placeholder
   * is replaced with the secret from the corresponding named token. The map
   * must contain at least one token.
   *
   * The delegation covers only the requested URL. Fetch redirect statuses
   * (301, 302, 303, 307, and 308) reject with {@link FetchError}, including
   * same-origin redirects and requests without placeholders.
   *
   * The response and its clones expose the server's body stream, `status`,
   * `ok`, `redirected`, response headers, and reason phrase. Redaction of
   * injected secrets from header values and `statusText` is best-effort.
   * These whole-secret forms are replaced with `[REDACTED]`: the raw value, its
   * Latin-1 decoding, URL/percent encodings, base64 and base64url (including
   * Basic credentials), hex, JSON string escapes, and the value with
   * surrounding HTTP whitespace trimmed. Each form is also built from the
   * value's `trim()`, `trimStart()`, and `trimEnd()` forms and from the same
   * forms stripped with a wider class (ECMAScript whitespace plus NUL,
   * U+001C–U+001F, and U+0085, a deliberate superset of what common runtimes
   * strip). Because the URL parser removes tab, CR, and LF from a URL and
   * strips C0 controls and spaces at its ends, the secret's form with those
   * removed is redacted too, as is that form with each `\` replaced by `/`
   * (an http(s) URL path sends `\` as `/`). Other URL-parser rewrites, such
   * as resolving `.` and `..` path segments and lowercasing the host, are not
   * covered. A secret whose stripped core is very short
   * causes broad over-redaction, which fails safe. A base64 token whose decoded bytes
   * contain the secret, and an IDNA (punycode) hostname label whose Unicode
   * form contains it, are replaced whole. A server that transforms or
   * truncates the secret, or splits it across headers, is not covered. A
   * header whose name contains a secret is dropped. `url` is the request URL
   * template with each placeholder shown as `[REDACTED]`, for diagnostics
   * only. The response has type `default`. The body is streamed as received
   * and is not redacted: it may contain data the server echoes.
   *
   * @param token - A single `CapabilityToken` or a `SecretTokenMap` mapping
   *   names to tokens obtained from `authorize()`.
   * @param request - The fetch request template with placeholders.
   * @returns A detached `Response` with best-effort redacted metadata and
   *   the vault metadata (`vaultResponse`).
   * @throws {AuthorizationDeniedError} If the token map is empty, or any token
   *   is invalid, belongs to another vault, or lacks keeper acknowledgement for release.
   * @throws {TokenExpiredError} If any token reaches its JWE deadline before
   *   dispatch.
   * @throws {VaultError} If a named placeholder references an unknown
   *   secret name.
   * @throws {FetchError} If the URL or a request header is malformed, the
   *   server sends a Fetch redirect, or the underlying network request fails.
   *   The message never quotes a rejected header value, and the same secret
   *   forms are redacted from any underlying error text it includes.
   */
  async fetch(
    token: CapabilityToken | SecretTokenMap,
    request: FetchRequest,
  ): Promise<{ response: Response; vaultResponse: VaultResponse }> {
    const { secrets, beforeDispatch } = this.#resolveSecrets(token, 'fetch')
    const response = await delegatedFetch(secrets, request, beforeDispatch)
    return {
      response,
      vaultResponse: { keyStatus: 'current' },
    }
  }

  /**
   * Execute a delegated command, injecting secrets from the token(s).
   *
   * **Single token:** every `{{secret}}` placeholder in `request.env` values
   * is replaced with the secret value.
   *
   * **Token map ({@link SecretTokenMap}):** every `{{secret:name}}` placeholder
   * is replaced with the secret from the corresponding named token. The map
   * must contain at least one token.
   *
   * Secret placeholders are not supported in `request.command` or
   * `request.args` — process arguments are visible to other processes via
   * `ps` and often collected in logs and telemetry.
   *
   * The raw secret is never exposed in the return value: by default the
   * captured `stdout`/`stderr` is scrubbed of every injected secret value and
   * its whitespace-stripped forms (see {@link redactSecrets}; replaced with
   * `[REDACTED]`), so a command that echoes the secret does not
   * leak it back. Pass `request.redact = false` to receive raw, unredacted
   * output — only when a caller genuinely needs it, since that forfeits the
   * guarantee.
   *
   * @param token - A single `CapabilityToken` or a `SecretTokenMap` mapping
   *   names to tokens obtained from `authorize()`.
   * @param request - The exec request template with placeholders. Set
   *   `redact: false` to opt out of output redaction.
   * @returns The command result (`stdout`, `stderr`, `exitCode`) together with
   *   the vault metadata (`vaultResponse`).
   * @throws {AuthorizationDeniedError} If the token map is empty, or any token
   *   is invalid, belongs to another vault, or lacks keeper acknowledgement for release.
   * @throws {TokenExpiredError} If any token reaches its JWE deadline before
   *   dispatch.
   * @throws {ExecError} If the command cannot be started (e.g. ENOENT),
   *   a placeholder references an unknown secret name, or a secret
   *   placeholder appears in the `command` or `args` field.
   */
  async exec(
    token: CapabilityToken | SecretTokenMap,
    request: ExecRequest,
  ): Promise<{ result: ExecResult; vaultResponse: VaultResponse }> {
    const { secrets, beforeDispatch } = this.#resolveSecrets(token, 'exec')
    const result = await delegatedExec(secrets, request, beforeDispatch)
    return {
      result,
      vaultResponse: { keyStatus: 'current' },
    }
  }

  /**
   * Create a controlled-direct `SecretAccessor` from a capability token.
   *
   * The accessor wraps the secret in a single-use, auto-zeroing `Buffer`. The
   * secret is accessible only through the `read()` callback while the JWE
   * is live and is zeroed immediately after the callback returns. `read()`
   * synchronously requires keeper audit acknowledgement before the callback.
   *
   * @param token - A `CapabilityToken` obtained from `authorize()`.
   * @returns A `SecretAccessor` that can be read exactly once.
   * @throws {AuthorizationDeniedError} If `token` is invalid or was not created
   *   by this vault instance, or if it is a signing-key token — a signing key
   *   carries no secret and cannot be read through `getSecret()` (use `sign()`).
   * @throws {TokenExpiredError} If the token has reached its JWE deadline.
   */
  getSecret(token: CapabilityToken): SecretAccessor {
    this.#requireReadableSecret(token)
    return createSecretAccessor(
      () => releaseCapabilitySecret(token, this.#capabilityOwner, 'read'),
      () => {
        validateCapabilityToken(token, this.#capabilityOwner)
      },
    )
  }

  /** Resolve live, same-vault secret claims for direct access. */
  #requireReadableSecret(token: CapabilityToken): void {
    const claims = validateCapabilityToken(token, this.#capabilityOwner)
    // Defense in depth: a signing-key token carries no secret and must never be
    // read through the secret-access path.
    if (isSigningClaims(claims)) {
      throw new AuthorizationDeniedError(
        'This capability token authorizes a signing key, not a secret — ' +
          'it cannot be read with getSecret(). Use sign() instead.',
      )
    }
    // Defense in depth: a JWE-based signing-key lease (kty: 'signing-key')
    // wraps the same VaultClaims shape as a secret token, so it is not caught
    // by the isSigningClaims() check above (which only recognizes the
    // separate in-memory `keyType` marker). A validated lease never carries a
    // `val`, so this also guards the narrowing below.
    if (claims.kty === 'signing-key') {
      throw new AuthorizationDeniedError(
        'This capability token authorizes a signing key, not a secret — ' +
          'it cannot be read with getSecret(). Use sign() instead.',
      )
    }
  }

  /**
   * Enroll a new signing keypair under `name` in the active backend.
   *
   * The keypair is generated and stored entirely backend-side (see
   * {@link SigningBackend}); the private key never enters vault claims, a
   * capability token, or the caller's process. Signing keys occupy a namespace
   * distinct from secrets, so a signing key and a secret can share a name
   * without colliding, and a signing key can never be read as a secret.
   *
   * @param name - Caller-facing signing key name. Must not contain `':'` (the
   *   `signing-key:` namespace separator).
   * @param algorithm - The JOSE signing algorithm (currently only `'ML-DSA-87'`).
   * @returns The public half of the newly enrolled key.
   * @throws {SigningNotSupportedError} If the active backend cannot sign.
   * @throws {InvalidAlgorithmError} If `algorithm` is not supported.
   * @throws {SigningKeyAlreadyExistsError} If a signing key already exists under `name`.
   * @throws {VaultError} If the backend raises a typed vault error; foreign failures are redacted.
   * @throws {VaultError} If `name` is empty or contains `':'`.
   * @public
   */
  async createSigningKey(name: string, algorithm: SigningAlgorithm): Promise<SigningPublicKey> {
    VaultKeeper.#validateName(name, 'signing key')
    const backend = this.#requireSigningBackend()
    const id = VaultKeeper.#signingKeyId(name)
    return useKeeperCustody(backend, this.#configDir, (custody) =>
      custody.enrollSigningKey(id, algorithm),
    )
  }

  /**
   * Export the SPKI PEM public key for the signing key named `name`.
   *
   * @param name - Caller-facing signing key name. Must not contain `':'`.
   * @returns The public key material (SPKI PEM, algorithm, kid).
   * @throws {SigningNotSupportedError} If the active backend cannot sign.
   * @throws {SigningKeyNotFoundError} If no signing key exists under `name`.
   * @throws {VaultError} If the backend raises a typed vault error; foreign failures are redacted.
   * @throws {VaultError} If `name` is empty or contains `':'`.
   * @public
   */
  async exportPublicKey(name: string): Promise<SigningPublicKey> {
    VaultKeeper.#validateName(name, 'signing key')
    const backend = this.#requireSigningBackend()
    return useKeeperCustody(backend, this.#configDir, (custody) =>
      custody.getSigningPublicKey(VaultKeeper.#signingKeyId(name)),
    )
  }

  /**
   * Mint a signing-key capability token for the key named `name`.
   *
   * The returned token carries only
   * `{ kid, algorithm, backendRef, keyType: 'signing-key' }`
   * — never any key material — and is accepted only by this vault instance's
   * {@link VaultKeeper.sign} method.
   * Passing it to `getSecret`/`fetch`/`exec` is rejected.
   *
   * @param name - Caller-facing signing key name. Must not contain `':'`.
   * @returns An opaque {@link CapabilityToken} usable with `sign()` on this instance.
   * @throws {SigningNotSupportedError} If the active backend cannot sign.
   * @throws {SigningKeyNotFoundError} If no signing key exists under `name`.
   * @throws {VaultError} If the backend raises a typed vault error; foreign failures are redacted.
   * @throws {VaultError} If `name` is empty or contains `':'`.
   * @public
   */
  async authorizeSigningKey(name: string): Promise<CapabilityToken> {
    VaultKeeper.#validateName(name, 'signing key')
    const backend = this.#requireSigningBackend()
    const id = VaultKeeper.#signingKeyId(name)
    const pub = await useKeeperCustody(backend, this.#configDir, (custody) =>
      custody.getSigningPublicKey(id),
    )
    return createSigningCapabilityToken(
      { keyType: 'signing-key', kid: pub.kid, algorithm: pub.algorithm, backendRef: id },
      this.#capabilityOwner,
    )
  }

  /**
   * Sign a caller-supplied payload with a signing-key capability token.
   *
   * The backend signs with the authorized key and suite via {@link SigningBackend.signForKey}.
   * The keeper verifies the signature against that public identity and records
   * release before returning it. The result is a detached-payload Compact JWS
   * (RFC 7515 §7.2.2 + RFC 7797 `b64:false`, `crit:["b64"]`, `alg:ML-DSA-87`) that
   * any standards-compliant JOSE library can verify given the payload and the
   * public key.
   *
   * @param token - A signing-key `CapabilityToken` issued by this vault instance's
   *   {@link VaultKeeper.authorizeSigningKey} method.
   * @param request - The payload to sign.
   * @param options - Optional {@link PresenceRequirementOptions}. When
   *   `requirePresencePerUse` is set, the signature is refused with a
   *   {@link NotCapableError} unless the backend can enforce fresh presence
   *   and returns evidence that this signature required a fresh action.
   * @returns The detached compact JWS and vault metadata.
   * @throws {AuthorizationDeniedError} If `token` is invalid, was issued by
   *   another vault instance, or is the wrong kind of capability. This check
   *   runs before selecting or invoking a signing backend.
   * @throws {SigningKeyNotFoundError} If the referenced key no longer exists.
   * @throws {VaultError} If the backend raises a typed vault error; foreign failures are redacted.
   * @throws {@link NotCapableError} If `options.requirePresencePerUse` is set
   *   and the active backend is not presence-per-use capable.
   * @public
   */
  async sign(
    token: CapabilityToken,
    request: SignRequest,
    options?: PresenceRequirementOptions,
  ): Promise<{ result: SignResult; vaultResponse: VaultResponse }> {
    const claims = requireSigningCapabilityClaims(token, this.#capabilityOwner)
    const backend = this.#requireBackend()
    // Capture the caller's bytes before custody or the audit path can yield.
    const payload =
      typeof request.payload === 'string'
        ? Buffer.from(request.payload, 'utf8')
        : Buffer.from(request.payload)
    const requirePresence = options?.requirePresencePerUse ?? false
    const jws = await useKeeperCustody(backend, this.#configDir, (custody) =>
      custody.sign(claims.backendRef, claims.kid, claims.algorithm, payload, requirePresence),
    )
    return {
      result: { jws },
      vaultResponse: { keyStatus: 'current' },
    }
  }

  /**
   * Verify a detached-payload Compact JWS against a public key — fully offline.
   *
   * This is a static, asynchronous method: no VaultKeeper instance, backend,
   * config, or capability token is required, so it is safe to call in CI or any
   * context holding only public material.
   *
   * Returns `false` for a signature that does not verify — a tampered payload,
   * the wrong key, or a structurally malformed JWS. It throws
   * {@link InvalidKeyMaterialError} only when the public key itself is not
   * parseable (or a private key was supplied) — an operational fault distinct
   * from a bad signature.
   *
   * @param request - The detached payload, the JWS, and the SPKI PEM public key.
   * @returns `true` if the signature is valid, `false` otherwise.
   * @throws {InvalidKeyMaterialError} If `request.publicKey` is not parseable
   *   SPKI public key material.
   * @public
   */
  static async verify(request: VerifyRequest): Promise<boolean> {
    return verifyDetachedJws(request)
  }

  /**
   * Resolve the active backend and assert it implements the signing contract.
   * @throws {SigningNotSupportedError} If the active backend cannot sign.
   */
  #requireSigningBackend(): SigningBackend {
    const backend = this.#requireBackend()
    if (!isSigningBackend(backend)) {
      throw new SigningNotSupportedError(
        `The active backend ('${backend.type}') does not implement the signing contract. ` +
          `The built-in '${BUILTIN_SIGNING_BACKENDS.join("', '")}' backend does, and a custom ` +
          'backend may implement SigningBackend.',
        backend.type,
        [...BUILTIN_SIGNING_BACKENDS],
      )
    }
    return backend
  }

  /**
   * Enforce a presence-per-use requirement on token setup.
   *
   * @remarks
   * When `require` is not `true` this is a no-op.
   * Otherwise it asks the keeper to probe the backend **fresh on every call**
   * (never cached across operations, so a prior satisfied call can never
   * satisfy a later one) and throws {@link NotCapableError} — before the caller
   * performs any credential/session/device operation — when the configured
   * instance does not advertise {@link BackendCapabilities.presencePerUse}, **or**
   * advertises it but does not force a fresh action for **this** `operation` (see
   * {@link BackendCapabilities.presenceEnforcedOperations}). The latter makes
   * enforcement operation-aware and fail-closed: e.g. 1Password `per-access`
   * forces presence for reads but not `store`/`delete`, so a flagged write is
   * refused here rather than silently passing through the cached session client.
   *
   * When the backend *is* capable for this operation, this returns and the
   * caller proceeds to the backend's ordinary operation, which by the meaning of
   * the capability forces a distinct fresh human action for this specific call.
   * The presence action itself (and any {@link PresenceDeclinedError}/
   * {@link PresenceTimeoutError}) therefore surfaces from that backend operation,
   * not from here — so two consecutive required-presence operations each drive
   * their own backend call and each demand their own fresh action.
   *
   * @throws {@link NotCapableError} If `require` is `true` and the backend either
   *   is not presence-per-use capable or does not force presence for `operation`.
   */
  async #enforcePresenceRequirement(
    backend: SecretBackend,
    target: string,
    operation: Extract<PresenceOperation, 'read'>,
    require: boolean | undefined,
  ): Promise<void> {
    if (require !== true) {
      return
    }
    const { capabilities, backendType } = await useKeeperCustody(
      backend,
      this.#configDir,
      async (custody, getBackendType) => ({
        capabilities: await custody.getCapabilitiesFor(target, operation),
        backendType: getBackendType(),
      }),
    )
    if (!capabilities.presencePerUse) {
      throw new NotCapableError(
        `This operation required presence-per-use, but the active backend ` +
          `('${backendType}') cannot guarantee it. ${PRESENCE_PER_USE_QUALIFYING_BACKENDS}`,
        backendType,
        'presencePerUse',
      )
    }
    // Operation-aware, fail-closed: a capable instance that only forces presence
    // for some operations (an explicit `presenceEnforcedOperations` list) must
    // refuse a flagged operation it does not cover, rather than passing without a
    // fresh action. An omitted list means "all keyed operations" (a touch device).
    const enforced = capabilities.presenceEnforcedOperations
    if (enforced !== undefined && !enforced.includes(operation)) {
      throw new NotCapableError(
        `This '${operation}' operation required presence-per-use, but the active backend ` +
          `('${backendType}') only enforces a fresh per-use action for ` +
          `[${enforced.join(', ')}] — not '${operation}'. ${PRESENCE_PER_USE_QUALIFYING_BACKENDS}`,
        backendType,
        'presencePerUse',
      )
    }
  }

  /** Map a caller-facing signing key name to its namespaced backend id. */
  static #signingKeyId(name: string): string {
    return `signing-key:${name}`
  }

  /**
   * Rotate the current encryption key.
   *
   * The previous key remains valid for decryption during the grace period
   * configured in `keyRotation.gracePeriodDays`. JWEs presented during the
   * grace period return a `rotatedJwt` in the `VaultResponse` so callers can
   * persist the updated token.
   *
   * With a persisted key store, the rotation is applied to the key state on
   * disk under the key-state lock shared with the native CLI and the WASM SDK,
   * and this instance then adopts the result. An instance opened before
   * another process revoked or rotated a key therefore cannot write the
   * revoked key back, and sees a rotation another process already made.
   *
   * @throws {RotationInProgressError} If a rotation is already in progress
   *   (i.e. a previous key is still within its grace period), including one
   *   another process persisted after this instance was opened.
   * @throws {FilesystemError} If the key-state lock stays held by another
   *   writer for the whole wait budget (10 seconds).
   */
  async rotateKey(): Promise<void> {
    const gracePeriodMs = this.#config.keyRotation.gracePeriodDays * 24 * 60 * 60 * 1000
    await this.#updateKeyManager((manager) => {
      manager.rotateKey(gracePeriodMs)
    })
  }

  /**
   * Emergency key revocation — invalidates the previous key immediately.
   *
   * After revocation, any JWE that was encrypted with the revoked key will
   * be permanently unreadable. A new encryption key is generated automatically
   * so that `setup()` can be called immediately after revocation. Like
   * {@link VaultKeeper.rotateKey}, a persisted store is updated from its
   * on-disk state under the key-state lock.
   */
  async revokeKey(): Promise<void> {
    await this.#updateKeyManager((manager) => {
      manager.revokeKey()
    })
  }

  /**
   * Apply `mutate` to the authoritative key state: the persisted store when
   * persistence is enabled, otherwise this instance's in-memory keys.
   */
  async #updateKeyManager(mutate: (manager: KeyManager) => void): Promise<void> {
    if (!this.#persistKeys) {
      mutate(this.#keyManager)
      return
    }
    await this.#queueKeyOperation(async () => {
      const before = this.#keyManager.getCurrentKey()
      try {
        await mutateKeyManager(
          this.#configDir,
          this.#keyManager,
          mutate,
          this.#dangerouslySkipAclCheck,
        )
      } finally {
        // Publication can succeed even when lock release fails. Invalidate
        // the old fingerprint whenever the writer installed a new snapshot.
        if (this.#keyManager.getCurrentKey() !== before) this.#keyFingerprint = undefined
      }
    })
  }

  /** Run a token operation with one coherent view of the current and grace-period keys. */
  #withFreshTokenKeys<T>(operation: () => Promise<T>): Promise<T> {
    if (!this.#persistKeys) return operation()
    return this.#queueKeyOperation(async () => {
      const fingerprint = await checkKeyState(this.#configDir)
      const cached = this.#keyFingerprint
      if (
        cached?.dev !== fingerprint.dev ||
        cached.ino !== fingerprint.ino ||
        cached.size !== fingerprint.size ||
        cached.mtimeNs !== fingerprint.mtimeNs
      ) {
        this.#keyManager.hydrate(await reloadKeyState(this.#configDir))
        // Keep the pre-read sample: a rename racing the read may cause one
        // extra reload, but cannot mark an older snapshot as the newer file.
        this.#keyFingerprint = fingerprint
      }
      return operation()
    })
  }

  /** Local ordering only. Readers never acquire the key-state writer lock. */
  #queueKeyOperation<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.#keyOperations.then(operation)
    this.#keyOperations = result.then(
      () => undefined,
      () => undefined,
    )
    return result
  }

  /**
   * Add or remove an executable from the development-mode whitelist.
   *
   * When an executable is in the development-mode list, identity verification
   * (TOFU hash checking) is skipped for that executable during `setup()`. This
   * is intended for local development workflows where the binary changes
   * frequently.
   *
   * @param executablePath - Absolute path to the executable to add or remove.
   * @param enabled - Pass `true` to add the executable to the list, `false`
   *   to remove it.
   */
  async setDevelopmentMode(executablePath: string, enabled: boolean): Promise<void> {
    if (this.#config.developmentMode === undefined) {
      if (enabled) {
        this.#config.developmentMode = { executables: [executablePath] }
      }
      return
    }

    const exes = this.#config.developmentMode.executables
    const idx = exes.indexOf(executablePath)

    if (enabled && idx === -1) {
      exes.push(executablePath)
    } else if (!enabled && idx !== -1) {
      exes.splice(idx, 1)
    }

    await Promise.resolve()
  }

  /**
   * Approve an executable for trust-on-first-use by recording its current
   * SHA-384 hash in the trust manifest.
   *
   * After approval, {@link VaultKeeper.setup} and
   * {@link VaultKeeper.checkExecutableTrust} recognize the executable (matched
   * by its resolved absolute path and content hash) as trusted, so callers can
   * skip an interactive approval prompt.
   *
   * The operation is idempotent: approving the same, unchanged executable more
   * than once leaves a single manifest entry.
   *
   * @param executablePath - Path to the executable to approve. Resolved to an
   *   absolute path before hashing and recording.
   * @returns The recorded trust status (always `trusted: true`).
   * @throws {FilesystemError} If the executable does not exist or cannot be read.
   * @public
   */
  async approveExecutable(executablePath: string): Promise<ExecutableTrustStatus> {
    const resolved = path.resolve(executablePath)
    const hash = await hashExecutable(resolved)
    const updated = await updateManifest(this.#configDir, (current) =>
      addTrustedHash(current, resolved, hash),
    )
    return {
      trusted: true,
      hash,
      hashMismatch: false,
      approvedHashes: updated.get(resolved)?.hashes ?? [hash],
      reason: 'Hash recorded in trust manifest',
    }
  }

  /**
   * Check whether an executable is trusted according to the trust manifest,
   * without modifying the manifest.
   *
   * This is a read-only probe. Unlike {@link VaultKeeper.setup}, it never
   * records a hash, so it can be used to decide whether an interactive approval
   * prompt is required before proceeding.
   *
   * @param executablePath - Path to the executable to check. Resolved to an
   *   absolute path before hashing and lookup.
   * @returns The current trust status. `trusted` is `true` only when the
   *   executable's current hash matches an approved manifest entry.
   * @throws {FilesystemError} If the executable does not exist or cannot be read.
   * @public
   */
  async checkExecutableTrust(executablePath: string): Promise<ExecutableTrustStatus> {
    const resolved = path.resolve(executablePath)
    const hash = await hashExecutable(resolved)
    const manifest = await loadManifest(this.#configDir)
    const approvedHashes = manifest.get(resolved)?.hashes ?? []

    if (isTrusted(manifest, resolved, hash)) {
      return {
        trusted: true,
        hash,
        hashMismatch: false,
        approvedHashes,
        reason: 'Hash found in trust manifest',
      }
    }

    const hashMismatch = approvedHashes.length > 0
    return {
      trusted: false,
      hash,
      hashMismatch,
      approvedHashes,
      reason: hashMismatch
        ? 'Executable hash changed from a previously approved value — re-approval required'
        : 'Executable not yet approved',
    }
  }

  // ---------------------------------------------------------------------------
  // Private helpers
  // ---------------------------------------------------------------------------

  /** Snapshot at least one of this vault's authorized secrets and recheck their leases at dispatch. */
  #resolveSecrets(
    token: CapabilityToken | SecretTokenMap,
    operation: 'fetch' | 'exec',
  ): {
    secrets: string | Record<string, string>
    beforeDispatch: () => void
  } {
    const capabilities: CapabilityToken[] = []
    const beforeDispatch = () => {
      const nowSec = tokenExpiryTime()
      let earliest: { token: CapabilityToken; deadline: number } | undefined
      for (const capability of capabilities) {
        const claims = validateCapabilityToken(capability, this.#capabilityOwner, nowSec)
        if ('exp' in claims && (earliest === undefined || claims.exp < earliest.deadline)) {
          earliest = { token: capability, deadline: claims.exp }
        }
      }
      // The full walk catches leases already observed expired during request preparation.
      // Resample through the earliest lease afterward so the walk cannot outlive its clock sample.
      if (earliest !== undefined) {
        validateCapabilityToken(earliest.token, this.#capabilityOwner)
      }
    }

    if (token instanceof CapabilityToken) {
      capabilities.push(token)
      this.#validateDelegatedSecret(token)
      return {
        secrets: releaseCapabilitySecret(token, this.#capabilityOwner, operation),
        beforeDispatch,
      }
    }
    let entries: [string, unknown][]
    try {
      entries = Object.entries(token)
    } catch {
      // Untyped callers can pass null or undefined, which Object.entries rejects.
      throw new AuthorizationDeniedError('Expected a CapabilityToken or a map of CapabilityTokens')
    }
    if (entries.length === 0) {
      throw new AuthorizationDeniedError(
        'At least one capability token is required for delegated access',
      )
    }

    const resolved: [string, CapabilityToken][] = []
    for (const [name, t] of entries) {
      if (!(t instanceof CapabilityToken)) {
        throw new AuthorizationDeniedError(
          `Invalid capability token for secret "${name}" — expected a CapabilityToken from authorize()`,
        )
      }
      this.#validateDelegatedSecret(t)
      resolved.push([name, t])
      capabilities.push(t)
    }
    // Object.fromEntries defines own properties, so a "__proto__" name is kept
    // as a real entry instead of being swallowed by the prototype setter.
    return {
      secrets: Object.fromEntries(
        resolved.map(([name, capability]) => [
          name,
          releaseCapabilitySecret(capability, this.#capabilityOwner, operation),
        ]),
      ),
      beforeDispatch,
    }
  }

  /**
   * Resolve a token to its secret claims, rejecting a signing-key token.
   *
   * Defense in depth: a signing-key capability must never be injectable as a
   * secret through `fetch()`/`exec()`. This rejects both the in-memory
   * signing-key token (`isSigningClaims`) and a JWE-based signing-key lease
   * (`kty: 'signing-key'`) — the two capability shapes are discriminated
   * differently but neither ever carries a secret value.
   */
  #validateDelegatedSecret(token: CapabilityToken): void {
    const claims = validateCapabilityToken(token, this.#capabilityOwner)
    if (isSigningClaims(claims)) {
      throw new AuthorizationDeniedError(
        'This capability token authorizes a signing key, not a secret — ' +
          'it cannot be injected into fetch() or exec().',
      )
    }
    if (claims.kty === 'signing-key') {
      throw new AuthorizationDeniedError(
        'This capability token authorizes a signing-key lease, not a secret — ' +
          'it cannot be injected into fetch() or exec().',
      )
    }
  }

  /**
   * Validate a caller-supplied resource name. `kind` names the resource in the
   * error so a signing-key caller is not told about a "secret".
   *
   * When `enforceReserved` is true (the default, used by name-creating/binding
   * paths — `store`/`setup` and every signing-key operation), the name may not
   * contain `':'`. The `signing-key:<name>` prefix is a reserved internal
   * namespace, so forbidding `':'` at creation time is what actually enforces
   * the documented guarantee that a secret and a signing key can never collide
   * under one name — the CLI's name pattern already forbids `':'`, and this
   * closes the same hole for direct library callers. Read/delete/existence
   * paths pass `false` so a legacy secret whose name contains `':'` (stored
   * before this rule, or seeded directly through a backend) stays reachable for
   * inspection and cleanup.
   */
  static #validateName(name: string, kind: 'secret' | 'signing key', enforceReserved = true): void {
    const noun = kind === 'secret' ? 'Secret' : 'Signing key'
    if (name.trim() === '') {
      throw new VaultError(`${noun} name must not be empty`)
    }
    if (enforceReserved && name.includes(':')) {
      throw new VaultError(
        `${noun} name must not contain ':'. The 'signing-key:' prefix is a reserved internal namespace, so a secret and a signing key can never collide under one name.`,
      )
    }
  }

  #resolveBackend(): SecretBackend {
    const enabledBackends = this.#config.backends.filter((b) => b.enabled)
    if (enabledBackends.length === 0) {
      throw new BackendUnavailableError(
        'No enabled backends configured',
        'none-enabled',
        this.#config.backends.map((b) => b.type),
      )
    }

    const firstEnabled = enabledBackends[0]
    if (firstEnabled === undefined) {
      throw new BackendUnavailableError('No enabled backends configured', 'none-enabled', [])
    }

    return BackendRegistry.create(
      firstEnabled.type,
      firstEnabled,
      this.#configDir,
      this.#dangerouslySkipAclCheck,
    )
  }

  /**
   * Resolve the backend-type hint used both for introspection
   * ({@link activeBackendType}) and for the `bkd` claim minted by
   * {@link setup}. A non-blank `override` wins (trimmed); an empty or
   * whitespace-only override is treated the same as no override, since
   * honoring it would mint a token with a blank `bkd` claim. Otherwise the
   * backend's declared `type` is used (trimmed), and a backend that declares
   * an empty or whitespace-only type — permitted for injected backends —
   * falls back to the stable `'custom'` sentinel. Centralizing this keeps
   * both paths in sync so no route ever mints a token with an empty `bkd`
   * claim (which {@link validateClaims} rejects, making the token unusable).
   */
  static #resolveBackendTypeHint(backendType: string, override?: string): string {
    const trimmedOverride = override?.trim()
    if (trimmedOverride !== undefined && trimmedOverride !== '') {
      return trimmedOverride
    }
    const declared = backendType.trim()
    return declared === '' ? 'custom' : declared
  }

  #requireBackend(): SecretBackend {
    // Resolve the configured backend lazily on first use so that trust-only
    // operations never require a healthy/registered backend. #resolveBackend()
    // throws BackendUnavailableError if none is enabled or it cannot be built.
    this.#backend ??= this.#resolveBackend()
    return this.#backend
  }

  #isDevModeExecutable(executablePath: string): boolean {
    if (this.#config.developmentMode === undefined) {
      return false
    }
    return this.#config.developmentMode.executables.includes(executablePath)
  }

  /**
   * Resolve the executable identity to embed in a minted token, enforcing that
   * the caller made an explicit trust decision.
   *
   * Returns the sentinel `'dev'` (no executable binding) when trust is
   * deliberately skipped or the path is on the development-mode allowlist;
   * otherwise runs TOFU *verification only* and returns the verified hash
   * together with a `commit` callback. Verification never writes to the trust
   * manifest by itself — `commit` stages that write, and the caller
   * ({@link VaultKeeper.setup}) must invoke it only after the operation trust
   * was gating has actually succeeded. This is the fail-fast/defer-write split
   * from issue #148: shape validation (missing/conflicting/legacy-sentinel)
   * still throws immediately here, before any backend read, but a
   * first-encounter or Sigstore hash is not durably recorded until `commit`
   * runs.
   *
   * @throws {ExecutableTrustRequiredError} If neither `executablePath` nor
   *   `skipTrust: true` is provided, if both are, or if `executablePath` is the
   *   retired legacy `'dev'` opt-out sentinel.
   * @throws {IdentityMismatchError} On a TOFU hash conflict. Conflicts never
   *   stage a manifest write regardless of whether `commit` is later called.
   */
  async #resolveExecutableIdentity(
    options: TrustChoiceInput | undefined,
  ): Promise<{ exeIdentity: string; commit: () => Promise<void> }> {
    const executablePath = options?.executablePath
    const skipTrust = options?.skipTrust === true
    const noCommit = (): Promise<void> => Promise.resolve()

    if (skipTrust && executablePath !== undefined) {
      throw new ExecutableTrustRequiredError(
        'VaultKeeper.setup() received both options.executablePath and ' +
          'options.skipTrust: true, which are mutually exclusive. Pass ' +
          'options.executablePath to verify the calling executable, or ' +
          'options.skipTrust: true to skip verification (development only) — not both.',
        'conflicting-choice',
      )
    }

    if (skipTrust) {
      // Explicit, greppable development-only opt-out: no executable identity is
      // bound. See the security warning on SetupOptions.skipTrust.
      return { exeIdentity: 'dev', commit: noCommit }
    }

    if (executablePath === undefined) {
      throw new ExecutableTrustRequiredError(
        'VaultKeeper.setup() requires an explicit executable-trust choice and ' +
          'no longer defaults to skipping verification. Either pass ' +
          "options.executablePath set to the calling executable's real path " +
          '(runs trust-on-first-use verification), or set options.skipTrust: ' +
          'true to deliberately skip verification (development only).',
        'missing-choice',
      )
    }

    // Reject the retired legacy opt-out sentinel. Before explicit-trust,
    // options.executablePath: 'dev' was the documented way to skip verification;
    // it is no longer special and would otherwise be resolved as a real path
    // (<cwd>/dev), hashed, and fail with a confusing "cannot read executable"
    // FilesystemError. Point migrating callers at the dedicated opt-out instead.
    if (executablePath === 'dev') {
      throw new ExecutableTrustRequiredError(
        "VaultKeeper.setup() no longer supports the legacy options.executablePath: 'dev' " +
          'sentinel for skipping trust verification. Set options.skipTrust: true to ' +
          'deliberately skip verification (development only), or pass ' +
          "options.executablePath set to the calling executable's real path to verify it.",
        'legacy-dev-sentinel',
      )
    }

    // A real path may still be exempted via the established development-mode
    // allowlist (setDevelopmentMode); otherwise run full TOFU verification.
    if (this.#isDevModeExecutable(executablePath)) {
      return { exeIdentity: 'dev', commit: noCommit }
    }

    // Resolve to an absolute path before verification so the manifest is keyed
    // consistently with approveExecutable() and checkExecutableTrust(), both of
    // which resolve. A relative path approved earlier (stored under its absolute
    // key) therefore matches here too.
    //
    // verifyTrustPending only *verifies* — a first-encounter or Sigstore hash
    // is staged on the returned value, not written. Committing it is deferred
    // to the caller (see #148).
    const pending = await verifyTrustPending(path.resolve(executablePath), {
      configDir: this.#configDir,
    })
    if (pending.tofuConflict) {
      // On a conflict the manifest holds at least one prior approved hash;
      // report the most recently approved one as the previous hash. Nothing
      // was staged for this conflict (verifyTrustPending never stages a write
      // on tofuConflict), so there is nothing to avoid committing here.
      const previousHash = pending.approvedHashes.at(-1) ?? pending.identity.hash
      throw new IdentityMismatchError(
        'Executable hash changed — re-approval required',
        previousHash,
        pending.identity.hash,
      )
    }
    return { exeIdentity: pending.identity.hash, commit: () => commitTrust(pending) }
  }

  async #decryptWithKeyResolution(
    jwe: string,
    kid: string | undefined,
  ): Promise<{ claims: VaultClaims; keyStatus: 'current' | 'previous' }> {
    // Try to find key by kid
    if (kid !== undefined) {
      const key = this.#keyManager.findKeyById(kid)
      if (key !== undefined) {
        const claims = await decryptToken(key.key, jwe)
        const isCurrent = key.id === this.#keyManager.getCurrentKey().id
        return {
          claims,
          keyStatus: isCurrent ? 'current' : 'previous',
        }
      }
      // kid not found — key may have been revoked
      throw new KeyRevokedError(
        `Token key ${kid} is unavailable because it was revoked, expired, or belongs to another vault. Mint a new token with this vault.`,
      )
    }

    // No kid — try current key first, then previous
    try {
      const claims = await decryptToken(this.#keyManager.getCurrentKey().key, jwe)
      return { claims, keyStatus: 'current' }
    } catch {
      const previousKey = this.#keyManager.getPreviousKey()
      if (previousKey !== undefined) {
        const claims = await decryptToken(previousKey.key, jwe)
        return { claims, keyStatus: 'previous' }
      }
      throw new VaultError('Failed to decrypt JWE with any available key')
    }
  }
}
