/**
 * Options for {@link WasmHostPlatform.exec} (issue #239). Every field is
 * optional; omitting all of them reproduces the pre-#239 2-argument
 * `exec(cmd, args)` behavior exactly: no stdin, the child inherits the host
 * process's environment unchanged, and the child inherits the host
 * process's current working directory unchanged.
 *
 * @public
 */
export interface ExecOptions {
  /** Bytes piped to the child process's stdin. Omit to pipe nothing in. */
  stdin?: Uint8Array
  /**
   * Extra/overriding environment variables layered onto the host process's
   * inherited environment — existing variables not named here are
   * preserved. The Node bridge ({@link createNodeHost}) implements this as
   * `{ ...process.env, ...env }`. Omit to leave the environment untouched.
   */
  env?: Record<string, string>
  /**
   * Working directory for the child process. Omit to inherit the host
   * process's current working directory.
   */
  cwd?: string
}

/**
 * A minimal HTTP request description for {@link WasmHostPlatform.httpFetch}.
 *
 * @public
 */
export interface HttpFetchRequest {
  method: string
  url: string
  headers: Record<string, string>
  body?: Uint8Array
}

/**
 * The response produced by {@link WasmHostPlatform.httpFetch}.
 *
 * @public
 */
export interface HttpFetchResponse {
  status: number
  headers: Record<string, string>
  body: Uint8Array
}

/**
 * Context for a {@link WasmHostPlatform.promptApproval} request.
 *
 * @public
 */
export interface ApprovalContext {
  /** Short machine-readable identifier for the action being approved (e.g. `'delegated-fetch'`). */
  action: string
  /** Human-readable detail shown to the approver (e.g. the resolved URL). */
  detail: string
}

/**
 * Metadata identifying one published version of a file. Bigints preserve file
 * identity and timestamp precision at the WASM boundary.
 * @public
 */
export interface FileFingerprint {
  /** Device or volume on which the file identity is unique, as an unsigned 64-bit value. */
  readonly dev: bigint
  /** File identity on that device or volume, as an unsigned 128-bit value. */
  readonly ino: bigint
  /** File length in bytes, as an unsigned 64-bit value. */
  readonly size: bigint
  /** Modification time in nanoseconds since the Unix epoch, as a signed 128-bit value. */
  readonly mtimeNs: bigint
}

/**
 * Host platform interface that bridges Node.js OS calls to the WASM module.
 *
 * Implementations of this interface are passed to the WASM VaultKeeper
 * constructor to provide file I/O, subprocess execution, and networking.
 *
 * @remarks
 * **No-reentrancy contract**: none of these methods may call back into the
 * vault (no `VaultKeeper` method calls, no `createVaultKeeper()`) during
 * their own execution. The Rust core does not guard against reentrant
 * calls; violating this can deadlock or corrupt in-flight state.
 *
 * @public
 */
export interface WasmHostPlatform {
  /**
   * Persist one keeper audit record, supplied as a complete JSON line with
   * its newline. Return true synchronously after the append is durable.
   * Throw when the record cannot be acknowledged. The keeper gates secret
   * release on this acknowledgement, including synchronous accessor reads.
   */
  recordAudit(line: string): true

  /**
   * Atomically publish complete owner-only file contents. Resolve to false
   * when the destination exists. Persistent initialization uses this method
   * when supplied and otherwise calls {@link WasmHostPlatform.writeFileIfAbsent}.
   * The content is borrowed until the returned promise settles and may be
   * cleared afterward. Copy it before retaining it beyond settlement.
   */
  publishFileIfAbsent?(path: string, content: Uint8Array): Promise<boolean>

  /**
   * @param options - Optional stdin/env/cwd (issue #239). Omitting `options`
   *   (or all of its fields) preserves the exact pre-#239 exec behavior.
   */
  exec(
    cmd: string,
    args: string[],
    options?: ExecOptions,
  ): Promise<{ stdout: Uint8Array; stderr: Uint8Array; exitCode: number }>
  /** Read bytes, following symbolic links. Persistent key reads must refuse
   * `EMLINK` when the opened inode still has multiple names after publication settles.
   */
  readFile(path: string): Promise<Uint8Array>
  /**
   * Read a regular file of at most `maxBytes` bytes through one handle,
   * without following a link at the final path component and without
   * blocking on a special file.
   *
   * @remarks
   * Each attempt opens `path` once with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY` (on Windows,
   * which lacks them, require the opened handle to have the `dev`/`ino`
   * identity an `lstat` of the path reported for a regular file), check that
   * the opened handle is a regular file with at most one hard link and no larger than `maxBytes` with
   * `fstat`, and read it through that handle, reading no more than
   * `maxBytes + 1` bytes. Reject with an error whose `code` is `ENOENT` for a
   * missing path, `ELOOP` for a link (dangling or not), directory, FIFO,
   * socket, device or other non-regular file, `EMLINK` for a file with multiple
   * hard links, and `EFBIG` for a file larger than `maxBytes`. If publication
   * temporarily adds a staging link, wait for publication to settle before retrying.
   *
   * When maxBytes is zero, check the final component's metadata without
   * opening it for data access. A nonempty regular file with at most one hard
   * link reports `EFBIG`. This lets a caller check an unreadable record
   * before replacing or removing it.
   *
   * The file backend reads each of its entries and its `.key` with this
   * method, so that a writer of a configured storage directory cannot swap a
   * checked entry for a link to another file, or for a FIFO that blocks the
   * read. Optional for compatibility with hosts written before this method:
   * when it is absent those reads fail closed with a `FilesystemError` whose
   * code is `ENOTSUP`, rather than falling back to
   * {@link WasmHostPlatform.readFile}, which follows links.
   * {@link createNodeHost} implements it.
   *
   * The SDK takes ownership of the returned `Uint8Array`: once it has copied
   * the bytes out (or refused an oversized result), it overwrites the array
   * with zeros, because the bytes may be key material. Return a fresh array on
   * every call, never a cached buffer or a view of memory the host still uses,
   * or that memory is zeroed under it. Only the array's own range is zeroed: a
   * view over a larger `ArrayBuffer` leaves the rest of that buffer untouched.
   *
   * @param path - The file to read.
   * @param maxBytes - The largest file, in bytes, to read; a larger one is
   *   rejected with code `EFBIG`.
   */
  readRegularFile?(path: string, maxBytes: number): Promise<Uint8Array>
  /**
   * Persist bytes with the given Unix mode, which may protect raw key material
   * such as the file backend's `.key`. Apply and verify that mode before
   * writing any bytes. ACLs must preserve the requested access restrictions
   * from file creation. On Unix the Node host stages a fresh file beside the
   * destination and publishes it by atomic rename; a destination symlink is
   * followed and the file is replaced at the link's target, leaving the link
   * in place, unless another user's link sits in a sticky, world-writable
   * directory, which is refused. On macOS the Node host stages inside a directory whose
   * inherited ACL it has cleared. Hosts on platforms without Unix mode bits
   * may ignore the mode hint.
   */
  writeFile(path: string, content: Uint8Array, mode: number): Promise<void>
  /**
   * Atomically publish a complete file. Resolves to false if the destination
   * already exists. The content is borrowed until the returned promise settles.
   * Reject with `LockingNotSupportedError` when this guarantee is unavailable.
   */
  writeFileIfAbsent?(path: string, content: Uint8Array, mode: number): Promise<boolean>
  /** Whether the directory entry exists, including a dangling symlink. */
  fileExists(path: string): Promise<boolean>
  /**
   * Resolve an existing path through filesystem aliases. Return the input for
   * a missing path and reject other lookup failures. Custom hosts need this
   * method to use an explicit file storage path or a legacy file store.
   */
  canonicalizePath?(path: string): Promise<string>
  deleteFile(path: string): Promise<void>
  /**
   * Create `path` exclusively (`O_CREAT | O_EXCL`, e.g. Node's
   * `open(path, 'wx', 0o600)`) with owner-only permissions and write
   * `content` to it. Reject with an error whose `code` is `EEXIST` when the
   * path already exists. Where the filesystem supports it, prefer writing
   * `content` to a temp sibling and hard-linking that to `path` (`link` also
   * fails with `EEXIST`), so the lock never exists without its content.
   *
   * @remarks
   * The core uses this as the cross-process lock (`keys.enc.lock`) for every
   * update to existing key state: token-key rotation and revocation and lease
   * revocations. It must exclude the native CLI and the TypeScript library,
   * which create the same file the same way. Without this method those
   * updates fail with `LockingNotSupportedError`; opening a vault and reading
   * key state do not need it. {@link createNodeHost} implements it.
   *
   * It must never replace an existing file: the core also uses it to put back
   * a lock it moved aside by mistake (see {@link WasmHostPlatform.renameFile}),
   * and that restore must lose to any lock created in the meantime.
   */
  tryCreateLockFile?(path: string, content: Uint8Array): Promise<void>
  /**
   * Resolve to the modification time of `path` in milliseconds since the
   * Unix epoch (for example Node's `lstat(path).mtimeMs`), or `undefined` when
   * it does not exist or is not a regular file. Judge the entry itself,
   * without following a symbolic link: the core reads a stale aside file of
   * the key-state lock only after this reports a time for it, so it never
   * reads through a link or opens a FIFO.
   *
   * @remarks
   * The core uses it to reclaim a `keys.enc.lock` whose marker is empty or not
   * a timestamp — left by a writer killed between creating the file and
   * writing its marker — once the file is more than 30 seconds old. Without
   * this method such a lock is never reclaimed automatically.
   * {@link createNodeHost} implements it.
   */
  fileModifiedMs?(path: string): Promise<number | undefined>

  /**
   * Sample the target's device, inode, byte length and nanosecond mtime in one
   * metadata query, following links like {@link WasmHostPlatform.readFile}.
   * Reject with `EMLINK` if token state still has multiple hard links after
   * publication settles so cached token keys cannot be reused for that inode.
   * Resolve to undefined only when the target is absent. The result uses the
   * same fields as a Node stat with bigint enabled. {@link createNodeHost}
   * supplies this method for persisted token authorization and issuance.
   */
  fileFingerprint(path: string): Promise<FileFingerprint | undefined>
  /**
   * Acquire exclusive access to the trust manifest at the supplied lock path.
   * Return the resolved directory containing the acquired lock and a
   * synchronous release function. Resolve aliases before waiting and use that
   * directory for lock acquisition and release. The caller uses it for all
   * manifest I/O in the transaction.
   *
   * @remarks
   * Hosts sharing a config directory must use the same interprocess protocol.
   * The default Node host coordinates with both CLIs and the TypeScript SDK.
   * A host without this capability cannot publish new trust approvals.
   */
  lockTrustManifest?(lockPath: string): Promise<{ directory: string; release: () => void }>
  /**
   * Rename `from` to `to`, replacing `to` if it exists, as one atomic
   * filesystem operation (POSIX `rename(2)`, Node's `fs.rename`). Reject when
   * `from` does not exist.
   *
   * @remarks
   * Key-state writes publish `keys.enc` with this method, so a reader never
   * sees a half-written file. The `keys.enc.lock` protocol also depends on it:
   * a stale lock is taken over, and a holder's own lock is released, by
   * renaming it to a unique name, so that only one writer ever acts on a given
   * lock file. A copy-then-delete implementation would let two writers both
   * "move" the same lock and admit two holders. {@link createNodeHost}
   * implements it with `fs.rename`.
   */
  renameFile(from: string, to: string): Promise<void>
  listDir(path: string): Promise<string[]>
  /**
   * List the names a backend can open as records, for inventories derived
   * from the directory rather than from an index. Apply `include` to each
   * entry name folded to ASCII lowercase before touching the entry, and
   * resolve to the folded names of included entries that resolve to regular
   * files, following symbolic links. Omit entries confirmed absent at the
   * folded spelling and entries that are not regular files. Keep an entry
   * whose resolution fails for another reason, so the reader reports that
   * failure. Resolve to an empty list only for a missing directory and
   * reject every other enumeration failure. The callback is valid until the
   * returned promise settles.
   *
   * @remarks
   * Optional for compatibility with hosts written before this method. When
   * it is absent, record inventories (YubiKey `list()`) fail closed with a
   * `FilesystemError` whose code is `ENOTSUP`, because the ordinary
   * {@link WasmHostPlatform.listDir} cannot be relied on to distinguish an
   * unreadable directory from an empty one.
   */
  listDirForLowercaseLookup?(path: string, include: (name: string) => boolean): Promise<string[]>
  platform(): string
  configDir(): string
  /**
   * Pre-#99 file store shared with TypeScript clients, when one exists.
   * Hosts that provide it must also provide {@link WasmHostPlatform.canonicalizePath}.
   *
   * @remarks
   * Must return a non-empty absolute path; any other value makes host
   * construction fail closed.
   *
   * {@link createNodeHost} grants it only when the config directory is the
   * machine default and the account home is a non-empty absolute path, and
   * defines it as a non-enumerable property, so spreading that host and
   * overriding `configDir()` (for example
   * `{ ...createNodeHost(), configDir: () => dir }`) does not inherit it.
   * A custom host that copies the property explicitly, or defines its own,
   * opts the resulting directory into retiring entries in the account's
   * legacy store on delete; pass the directory to `createNodeHost(dir)`
   * instead to keep a custom directory isolated.
   */
  legacyFileStoreDir?(): string
  /**
   * How store keys are opened: the passphrase that wraps them, and whether a
   * plain key file may be used (development only). A host without this method
   * is locked: no file store or signing key can be created or opened.
   * {@link createNodeHost} reads `VAULTKEEPER_PASSPHRASE` and
   * `VAULTKEEPER_DEV_PLAIN_KEY=1` from the environment.
   */
  keyUnlock?(): { passphrase?: string; allowPlainKey?: boolean }
  /**
   * Perform an HTTP request through the host's networking stack (issue
   * #239). {@link createNodeHost} implements this over the global `fetch`.
   *
   * @remarks
   * No core consumer calls this yet — the delegated-access port (a later
   * issue) is the first real caller. A host that cannot supply real
   * networking may still implement this and reject every call; the WASM
   * core surfaces that as a `FetchError`.
   */
  httpFetch(request: HttpFetchRequest): Promise<HttpFetchResponse>
  /**
   * Optional interactive human-approval capability (issue #239). Absent
   * means "no interactive approval available" — the Rust core treats that
   * as an automatic refusal (fail closed), never an automatic allow. No
   * consumer wires this up yet.
   */
  promptApproval?(context: ApprovalContext): Promise<boolean>
}

/**
 * Capabilities a host-implemented {@link HostSecretBackend} may advertise.
 *
 * @remarks
 * Kept as a loose passthrough on purpose: the authoritative Rust-side
 * capability shape (`BackendCapabilities`) is owned by issue #242, which had
 * not landed when this contract was published. This type is the seam that
 * lets a host probe/report capabilities today without inventing a parallel
 * convention; expect its shape to narrow once #242 lands.
 *
 * @public
 */
export type HostBackendCapabilities = Record<string, unknown>

/**
 * Contract a JS/TS-implemented secret backend must satisfy to be driven by
 * the Rust core via `JsSecretBackend` (`crates/vaultkeeper-wasm`).
 *
 * Mirrors the Rust custody `SecretBackend` trait
 * (`crates/vaultkeeper-custody/src/backend/types.rs`): `type`/`displayName` are
 * synchronous identity, everything else is async. Every byte payload at this
 * boundary is a `Uint8Array` — never a Node `Buffer` — so the contract is
 * identical whether the backend runs under Node or another JS host.
 *
 * @remarks
 * **No-reentrancy contract**: none of these methods may call back into the
 * vault (no `VaultKeeper` method calls, no `authorize()`/`setup()`) during
 * their own execution. The Rust core does not guard against reentrant calls;
 * violating this can deadlock or corrupt in-flight state.
 *
 * **Phase 0 scope**: the current `JsSecretBackend` scaffold
 * (`crates/vaultkeeper-wasm/src/wasm_impl.rs`) only dispatches
 * `type`/`displayName`/`isAvailable`/`store`/`retrieve`/`delete`/`exists`/`list`.
 * `getCapabilities`, `generateSigningKey`, `getPublicKey`, and `signWithKey`
 * are published here as the forward-looking contract shape, but are not yet
 * called from Rust — the capability trait (issue #242) and signing trait
 * (issue #237) they depend on had not landed when this contract was
 * published. Registry dispatch (making a `JsSecretBackend` reachable via
 * `BackendRegistry`) is also a later phase.
 *
 * @public
 */
export interface HostSecretBackend {
  readonly type: string
  readonly displayName: string
  isAvailable(): Promise<boolean>
  /**
   * Store `secret`, a **UTF-8 encoded** byte payload — the Rust core's
   * `SecretBackend` trait this contract mirrors is `&str`/`String`-based, so
   * `JsSecretBackend` (`crates/vaultkeeper-wasm/src/wasm_impl.rs`) decodes
   * these bytes as UTF-8 on the way in. `Uint8Array` is used here (rather
   * than a JS `string`) only to keep the boundary encoding-agnostic and
   * `Buffer`-free; it is not a license to store arbitrary binary data.
   * Non-UTF-8 bytes are rejected at the boundary, not silently mangled.
   */
  store(id: string, secret: Uint8Array): Promise<void>
  /**
   * Retrieve the secret stored under `id`, encoded the same way `store` was
   * called — UTF-8 bytes, not arbitrary binary. A non-UTF-8 result surfaces
   * as an error rather than producing corrupted text.
   */
  retrieve(id: string): Promise<Uint8Array>
  delete(id: string): Promise<void>
  exists(id: string): Promise<boolean>
  list?(): Promise<string[]>
  getCapabilities?(): Promise<HostBackendCapabilities>
  generateSigningKey?(name: string, algorithm: string): Promise<void>
  getPublicKey?(name: string): Promise<Uint8Array>
  signWithKey?(name: string, data: Uint8Array): Promise<Uint8Array>
}

/**
 * Options for creating a WasmVaultKeeper instance.
 *
 * @public
 */
export interface VaultKeeperOptions {
  skipDoctor?: boolean
  /**
   * Permit the built-in Node host to write when it cannot clear a macOS staging ACL.
   * Defaults to false. Each affected write warns that other users may be able to read the key.
   */
  dangerouslySkipAclCheck?: boolean
}

/**
 * Options for {@link VaultKeeper.setup} that are independent of the mandatory
 * executable-trust choice. Intersected with that choice to form
 * {@link SetupOptions}.
 *
 * @public
 */
export interface SetupOptionsBase {
  ttlMinutes?: number
  useLimit?: number
  /**
   * Backend identifier recorded as a claim label in the minted token's `bkd`
   * claim. This is a label only: it does not select, connect to, or route
   * through a functional backend. Setting `'keychain'`, for example, records the
   * string `'keychain'` in the token without performing any keychain access. This
   * WASM SDK's `setup()` mints the token directly from the supplied secret value
   * and never reads from a backend.
   */
  backendType?: string
}

/**
 * Options for the setup (token creation) operation.
 *
 * @remarks
 * The executable-trust choice is **mandatory and mutually exclusive**, and the
 * type system enforces it: `SetupOptions` is {@link SetupOptionsBase}
 * intersected with a choice of **exactly one** of `executablePath` (run
 * trust-on-first-use verification — the production choice) or `skipTrust: true`
 * (deliberately skip verification — development only). An options object with
 * **neither** field, or with **both**, fails to typecheck; and because
 * {@link VaultKeeper.setup}'s options argument is required, a 2-argument
 * `vault.setup(name, value)` call and a `vault.setup(name, value, {})` call are
 * compile-time type errors rather than runtime-only failures.
 * `ExecutableTrustRequiredError` remains a
 * runtime backstop for callers without static typing (e.g. plain JavaScript),
 * and is still thrown if `executablePath` is the retired legacy `'dev'`
 * sentinel. This mirrors the TypeScript `vaultkeeper` library's `SetupOptions`.
 *
 * @public
 */
export type SetupOptions = SetupOptionsBase &
  (
    | {
        /**
         * The calling executable's real path. When supplied, `setup()` hashes
         * the executable and runs trust-on-first-use verification (Sigstore →
         * trust-manifest match → TOFU first-encounter), binding the verified
         * hash into the minted token's `exe` claim; a hash conflicting with a
         * previously approved value throws `IdentityMismatchError`. Mutually
         * exclusive with `skipTrust`. The retired `'dev'` sentinel is rejected —
         * use `skipTrust: true` to skip verification instead.
         */
        executablePath: string
        skipTrust?: never
      }
    | {
        /**
         * Development-only opt-out that deliberately skips binding a real
         * executable identity, producing a `'dev'`-bound token (no executable
         * identity bound). Mutually exclusive with `executablePath`.
         */
        skipTrust: true
        executablePath?: never
      }
  )

/**
 * Trust tier classification.
 *
 * @public
 */
export type TrustTier = '1' | '2' | '3'

/**
 * Key status in the vault response.
 *
 * @public
 */
export type KeyStatus = 'current' | 'previous' | 'deprecated'

/**
 * Claims embedded in a JWE token, as returned by {@link AuthorizeResult}.
 *
 * The raw secret value (`val`) is deliberately **absent** — it is never part
 * of `authorize()`'s return shape. Read the secret through
 * {@link SecretAccessor} instead.
 *
 * @public
 */
export interface VaultClaims {
  jti: string
  exp: number
  iat: number
  sub: string
  exe: string
  use?: number | null
  tid: TrustTier
  bkd: string
  ref: string
}

/**
 * Response from token authorization.
 *
 * @public
 */
export interface VaultResponse {
  keyStatus: KeyStatus
  rotatedJwt?: string | null
}

/**
 * A one-time accessor for the raw secret produced by `authorize()`.
 *
 * Mirrors the `getSecret()` pattern in the TypeScript library: the
 * plaintext secret is exposed only through a single `read()` callback and
 * cannot be read a second time. This keeps the secret out of the default
 * return shape and confines its lifetime to the callback.
 *
 * @public
 */
export interface SecretAccessor {
  /**
   * Invoke `fn` synchronously with the raw secret after audit acknowledgement
   * and a final expiry check. The secret must not be retained beyond `fn`'s execution.
   *
   * @throws AccessorConsumedError after the one-time release request is consumed.
   * @throws AuthorizationDeniedError if the audit sink cannot acknowledge the release.
   * @throws TokenExpiredError if the token expires before release.
   */
  read<T>(fn: (secret: string) => T): T

  /** Whether a release attempt remains pending. The read still checks eligibility. */
  readonly available: boolean
}

/**
 * Authorization result. Combines the validated claims (secret redacted), the
 * response metadata, and a one-time {@link SecretAccessor} for the plaintext
 * secret.
 *
 * @public
 */
export interface AuthorizeResult {
  claims: VaultClaims
  response: VaultResponse
  secret: SecretAccessor
}

/**
 * Preflight check status (Rust kebab-case serialization).
 *
 * @public
 */
export type PreflightCheckStatus = 'ok' | 'missing' | 'version-unsupported'

/**
 * Individual preflight check result. The Rust struct serializes with
 * `#[serde(rename_all = "camelCase")]`, so the wire/JSON field names here
 * are camelCase (matching this interface), not the Rust source's
 * snake_case.
 *
 * `required` reflects whether this dependency is required for the
 * active/configured backend(s); plugin-backend checks (`op`, `ykman`) are
 * `required: false` when their backend isn't enabled (issue #116).
 *
 * @public
 */
export interface PreflightCheck {
  name: string
  status: PreflightCheckStatus
  version?: string | null
  reason?: string | null
  required: boolean
}

/**
 * Overall preflight result.
 *
 * @public
 */
export interface PreflightResult {
  ready: boolean
  checks: PreflightCheck[]
  warnings: string[]
  nextSteps: string[]
}

/**
 * Vault configuration.
 *
 * @public
 */
export interface VaultConfig {
  version: number
  backends: {
    type: string
    enabled: boolean
    plugin?: boolean
  }[]
  keyRotation: {
    gracePeriodDays: number
  }
  defaults: {
    ttlMinutes: number
    trustTier: TrustTier
  }
  developmentMode?: {
    executables: string[]
  } | null
}
