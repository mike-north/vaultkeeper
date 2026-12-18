/* tslint:disable */
/* eslint-disable */

/**
 * An operation can only select its corresponding keeper entry point.
 */
export enum HostCustodyOperation {
    Store = 0,
    Delete = 1,
    Exists = 2,
    Capabilities = 3,
    ReadCapabilities = 4,
    SignCapabilities = 5,
    Retrieve = 6,
}

/**
 * Result of a successful [`WasmVaultKeeper::authorize`] call.
 *
 * Carries redacted metadata and a one-use request bound to a vault-local
 * handle. The handle can also be used for metadata lookup or cancellation.
 */
export class WasmAuthorization {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Consume the keeper release request synchronously. The JS string is
     * created from a borrow so the original Rust allocation is scrubbed.
     */
    readSecret(): string;
    /**
     * The validated token claims, with the raw secret (`val`) redacted.
     */
    readonly claims: any;
    /**
     * The underlying core capability handle id (issue #241 AC6). Usable
     * with `WasmVaultKeeper.resolveSecretClaims`/`releaseHandle`.
     */
    readonly handleId: string;
    /**
     * The authorization response (key status, optional rotated token).
     */
    readonly response: any;
    /**
     * Whether a read attempt remains pending. Release still checks eligibility.
     */
    readonly secretAvailable: boolean;
}

/**
 * WASM-exposed VaultKeeper wrapper.
 */
export class WasmVaultKeeper {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Admit a sealed token and expose redacted metadata. Only the opaque
     * capability handle leaves core storage until synchronous keeper release.
     */
    authorize(jwe: string): Promise<WasmAuthorization>;
    /**
     * Get the current configuration as JSON.
     */
    config(): any;
    /**
     * Delete a secret after keeper acknowledgement for the configured file backend.
     */
    delete(id: string): Promise<void>;
    /**
     * Run doctor checks and return a PreflightResult as JSON.
     */
    doctor(): Promise<any>;
    /**
     * Explicitly release a capability handle (issue #241 AC6). Returns
     * `true` if a handle was actually present and removed, `false` if it
     * was already gone (released, expired, or evicted). A caller that is
     * done with a handle should call this rather than waiting on its
     * expiry. Throws an `authorization-denied` error for a `handleId` that
     * is not even shaped like a real handle (see
     * `validate_handle_id_shape`), rather than allocating/looking it up.
     */
    releaseHandle(handle_id: string): boolean;
    /**
     * Resolve non-secret claims for a live secret handle. The `val` field is absent.
     */
    resolveSecretClaims(handle_id: string): any;
    /**
     * Retrieve a file-backed secret through the keeper, then decode for the
     * SDK's text boundary while the custody allocation remains zeroizing.
     */
    retrieve(id: string): Promise<string>;
    /**
     * Emergency key revocation — removes previous key and generates a new current key.
     */
    revokeKey(): Promise<void>;
    /**
     * Rotate the encryption key.
     */
    rotateKey(): Promise<void>;
    /**
     * Create a JWE token encapsulating a secret.
     *
     * When `options.executablePath` is supplied, the executable is hashed and
     * run through trust verification (Sigstore → trust-manifest match → TOFU
     * first-encounter) via the host bridge; a first-encounter TOFU record is
     * persisted only after the token has been minted (issue #148).
     */
    setup(secret_name: string, secret_value: string, options: any): Promise<string>;
    /**
     * Store a secret after keeper acknowledgement for the configured file backend.
     *
     * The resolved configuration selects the file store for every operation.
     */
    store(id: string, secret: string): Promise<void>;
}

/**
 * Diagnostic-only export: constructs one instance of every `VaultError`
 * variant with fixed dummy field values and converts each through the real
 * `vault_error_to_js` bridge, exactly as a genuine thrown error would be.
 *
 * This exists solely so `error-parity.test.ts` can round-trip real
 * bridge-produced values through the TypeScript reconstruction map, instead
 * of guessing at the JSON shape `vault_error_to_js` produces. It is not part
 * of the SDK's public TypeScript API (`packages/vaultkeeper-wasm/src/index.ts`
 * does not re-export it) and is never called from a real code path — see
 * `all_variants_for_parity_test` in `crates/vaultkeeper-core/src/errors.rs`
 * for the fixture values.
 */
export function __testAllVaultErrors(): Array<any>;

/**
 * Diagnostic-only export exercising `HostPlatform::exec` directly through
 * the real `JsHostPlatform` bridge (issue #239 AC1, and the malformed-result
 * hardening below it). Lets tests drive a mock host whose `exec()` returns a
 * malformed `stdout`/`stderr`/`exitCode` without needing a core consumer
 * that calls `exec` with such a host. Not part of the SDK's public
 * TypeScript API (`packages/vaultkeeper-wasm/src/index.ts` does not
 * re-export it).
 *
 * `host` must satisfy the full `JsHostPlatform::new` contract (`platform()`,
 * `configDir()`) in addition to `exec()`, since it's constructed the same
 * way a real `WasmVaultKeeper` host is.
 */
export function __testExec(host: any, cmd: string, args: string[]): Promise<any>;

/**
 * Diagnostic-only export exercising `HostPlatform::http_fetch` directly
 * through the real `JsHostPlatform` bridge (issue #239 AC2 — "land the
 * primitive with direct tests"). No core consumer calls `http_fetch` yet
 * (see the trait default in `crates/vaultkeeper-custody/src/backend/types.rs`),
 * so this is the only way to exercise the bridge end-to-end today. Not part
 * of the SDK's public TypeScript API (`packages/vaultkeeper-wasm/src/index.ts`
 * does not re-export it).
 *
 * `host` must satisfy the full `JsHostPlatform::new` contract (`platform()`,
 * `configDir()`) in addition to `httpFetch()`, since it's constructed the
 * same way a real `WasmVaultKeeper` host is.
 */
export function __testHttpFetch(host: any, request: any): Promise<any>;

/**
 * Diagnostic-only export exercising `JsSecretBackend::delete`.
 */
export function __testJsSecretBackendDelete(host: any, id: string): Promise<void>;

/**
 * Diagnostic-only export exercising `JsSecretBackend::exists`.
 */
export function __testJsSecretBackendExists(host: any, id: string): Promise<boolean>;

/**
 * Diagnostic-only export exercising `JsSecretBackend::is_available`.
 */
export function __testJsSecretBackendIsAvailable(host: any): Promise<boolean>;

/**
 * Diagnostic-only export exercising `JsSecretBackend::list`
 * (`ListableBackend`), including the `NotCapable` path when the JS mock
 * doesn't provide `list()`.
 */
export function __testJsSecretBackendList(host: any): Promise<string[]>;

/**
 * Diagnostic-only export: constructs a `JsSecretBackend` from `host` and
 * returns its `{ type, displayName }` identity — issue #239 AC5 "unit
 * coverage with a mock JS backend". Not part of the SDK's public TypeScript
 * API.
 */
export function __testJsSecretBackendMeta(host: any): any;

/**
 * Diagnostic-only export exercising `JsSecretBackend::retrieve`.
 */
export function __testJsSecretBackendRetrieve(host: any, id: string): Promise<string>;

/**
 * Diagnostic-only export exercising `JsSecretBackend::store`. Its text input
 * reaches the host via the same `Uint8Array` contract as other custody values.
 */
export function __testJsSecretBackendStore(host: any, id: string, secret: string): Promise<void>;

/**
 * Diagnostic-only export proving the core-resident environment-profile
 * loader (issue #277) is reachable from the TS path through the real WASM
 * binary (AC7's wasm-bridge half; the Rust half is
 * `crates/vaultkeeper-core/tests/profile_loader_integration.rs`). Not part
 * of the SDK's public TypeScript API — `packages/vaultkeeper-wasm/src/index.ts`
 * does not re-export it.
 *
 * `config_defaults` is `{ ttlMinutes: number, trustTier: 1 | 2 | 3 }`,
 * mirroring `config.json`'s `defaults` shape; this function performs the
 * same `ttlMinutes` → seconds conversion
 * `vaultkeeper_core::profile::ProfileDefaults::from_vault_defaults` does.
 */
export function __testLoadProfile(json: string, config_defaults: any): any;

/**
 * Diagnostic-only export exercising `HostPlatform::prompt_approval`
 * directly through the real `JsHostPlatform` bridge (issue #239 AC3). Not
 * part of the SDK's public TypeScript API.
 */
export function __testPromptApproval(host: any, action: string, detail: string): Promise<boolean>;

/**
 * Diagnostic-only export: runs the Rust core's `validate_claims` — the
 * single validation chokepoint every token passes through — directly against
 * a caller-supplied claims payload, without needing a real JWE, key, or
 * `VaultKeeper` instance.
 *
 * `claims_json` must deserialize as `VaultClaims`. Returns `Ok(())` when
 * validation passes, or a `JsValue` produced by the real `vault_error_to_js`
 * bridge (matching every other error surfaced from this binary) when it
 * fails.
 *
 * This exists so `packages/cli-tests/test/conformance/claims-validation-parity.test.ts`
 * can assert the Rust core and the TypeScript library's `validateClaims`
 * (`packages/vaultkeeper/src/jwe/claims.ts`) produce byte-identical error
 * messages for the same malformed claims payload (issue #280) — it is not
 * part of the SDK's public TypeScript API (`../index.ts` does not re-export
 * it) and is never called from a real code path.
 *
 * # Errors
 * Returns the bridged `VaultError` when `claims_json` fails to parse as
 * `VaultClaims`, or when `validate_claims` rejects the parsed claims.
 */
export function __testValidateClaims(claims_json: string, used_count: bigint): void;

/**
 * Diagnostic-only export listing a YubiKey record directory through the real
 * `JsHostPlatform` bridge, so tests can confirm the strict-listing feature
 * probe fails closed for hosts without `listDirForLowercaseLookup`. Not part
 * of the SDK's public TypeScript API.
 */
export function __testYubikeyList(host: any): Promise<string[]>;

/**
 * The canonical list of every machine-readable `vaultErrorCode` this WASM
 * binary can throw — the single source of truth for the error taxonomy (see
 * `ALL_ERROR_CODES` in `crates/vaultkeeper-core/src/errors.rs`).
 *
 * `packages/vaultkeeper-wasm/src/test/error-parity.test.ts` fetches this
 * exact list at test time and asserts it equals the TypeScript
 * reconstruction map's known codes exactly, catching drift between the two
 * languages in either direction.
 */
export function allVaultErrorCodes(): string[];

/**
 * Authenticate a candidate under its original entry id before choosing a
 * primary or backup. Keep key and plaintext scoped to this call.
 *
 * # Errors
 * The transferred key is an invalid length.
 */
export function authenticatesStoreRecovery(key: Uint8Array, id: string, envelope: string, marked: boolean): boolean;

/**
 * Factory function to create a WasmVaultKeeper.
 */
export function createVaultKeeper(host: any, options: any): Promise<WasmVaultKeeper>;

/**
 * Initialize the WASM module. Called once on load.
 */
export function init(): void;

/**
 * Upgrade a store's still-encrypted entries to the current format.
 *
 * A pure function: `vault_json` is a serialized vault of encrypted entries
 * (no file IO happens here), `key` is the store key the host unlocked, and
 * the result is the same vault in the current format. The host owns all file
 * work: load the whole vault, stage the result beside the store, swap it in
 * atomically, keep the old entries until `verifyStoreVault` passes.
 *
 * # Errors
 *
 * A malformed vault, an entry that does not authenticate, or a format
 * version this build does not know.
 */
export function migrateStoreVault(key: Uint8Array, vault_json: string, marked: boolean): string;

/**
 * Run the Node sealed-token handoff only after synchronous audit acknowledgement.
 * The Node wrapper holds the authenticated bytes and owns JS text decoding.
 */
export function releaseHostSealedSecret(audit_host: any, operation: string, asset: string, jwe: string, handoff: Function): any;

/**
 * Bridge byte payloads and a synchronous audit callback into the keeper.
 */
export function runHostCustody(host: any, audit_host: any, operation: HostCustodyOperation, id: string, secret: Uint8Array, require_presence: boolean): Promise<any>;

/**
 * Dispatch signing operations from a trusted local SDK. The SDK validates its
 * process-local capability before submitting a sign request to this port.
 */
export function runHostSigning(host: any, audit_host: any, id: string, command: string, payload: Uint8Array, require_presence: boolean): Promise<any>;

/**
 * Check that every entry of a vault decrypts under its id, returning nothing.
 *
 * # Errors
 *
 * The first entry that is malformed, in an older format, or that fails
 * authentication.
 */
export function verifyStoreVault(key: Uint8Array, vault_json: string): void;
