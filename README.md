# vaultkeeper

Unified, policy-enforced secret storage across OS backends. By default secrets are stored in a portable, self-contained AES-256-GCM encrypted file; your platform's native credential store (macOS Keychain, Windows DPAPI) is available as an explicit opt-in. Secrets are accessed through short-lived JWE tokens, and no secret ever appears in a return value — callers use delegated patterns that inject the value at the last possible moment.

Available as a **native Rust CLI**, a **TypeScript library**, a **WASM-backed SDK**, and a **Node.js CLI**.

<details>
<summary><strong>TL;DR — jump straight to the runnable bits</strong></summary>

The package matrix, install notes, and platform tables below are reference material. If you just
want working lines to copy:

- **CLI (shell/CI):** [`vaultkeeper` command quick start](#cli-usage)
- **TypeScript library:** [TypeScript quick start](#typescript-quick-start)
- **WASM SDK:** [WASM SDK quick start](#wasm-sdk-quick-start)

Minimal TypeScript-library flow (zero-config: safe `file` backend, no OS keychain touched; opt into keychain/DPAPI/`secret-tool` with a config file):

```ts
import { VaultKeeper } from 'vaultkeeper'

const vault = await VaultKeeper.init() // zero-config default: safe `file` backend when no config exists
await vault.store('MY_API_KEY', 'my-secret-value')
// `setup()` requires exactly one trust choice. `{ skipTrust: true }` (development
// only) keeps this snippet safe to re-run; in production bind a STABLE
// executablePath (a released binary, or process.execPath) — NOT process.argv[1],
// whose hash changes on every rebuild and would throw IdentityMismatchError on
// the next run. See "Trust and identity" below.
const jwe = await vault.setup('MY_API_KEY', { skipTrust: true })
const { token } = await vault.authorize(jwe)
await vault.fetch(token, {
  url: 'https://api.example.com/data',
  headers: { Authorization: 'Bearer {{secret}}' },
})
```

Minimal CLI flow:

<!-- readme-example: skip - `exec` targets a placeholder caller path; see the CLI README for a runnable sign/verify walkthrough -->

```sh
vaultkeeper config init                       # safe default: file backend
echo "my-secret-value" | vaultkeeper store --name MY_API_KEY
vaultkeeper exec --secret MY_API_KEY --env API_KEY --caller /usr/local/bin/my-tool -- ./run.sh
```

</details>

## Which package should I use?

- **`vaultkeeper`** — the pure TypeScript library. Use this by default: it offers the delegated access patterns (`fetch()`, `exec()`, `getSecret()`) that keep raw secrets out of application memory. With no config file present it uses the safe `file` backend, same as the WASM SDK; `vaultkeeper config init` writes that same `file` default. To opt into your platform's native credential store instead, run `vaultkeeper config init --backend keychain` (macOS) / `--backend dpapi` (Windows), or set it in an explicit config.
- **`@vaultkeeper/wasm`** — a WASM-backed SDK with a similar feature set, backed by the Rust core instead of the `jose` npm package. Reach for it when you specifically need the Rust implementation (e.g. to match native-CLI behavior exactly) or want to avoid a `jose` dependency. It hardcodes the file backend rather than using platform defaults — see [WASM SDK quick start](#wasm-sdk-quick-start).
- **`@vaultkeeper/cli`** — the Node.js CLI (`vaultkeeper` on the command line). Use this for shell scripts, CI pipelines, or interactive use where you don't need a library API at all.

## Installation

### Native CLI (Rust)

Build from source using Cargo:

```sh
cargo install vaultkeeper-cli
```

This installs the `vaultkeeper` binary into `~/.cargo/bin/`.

**Requirements:** Rust toolchain (rustup)

### Node.js CLI

```sh
pnpm add -g @vaultkeeper/cli
# or
npm install -g @vaultkeeper/cli
```

Then run:

```sh
vaultkeeper --help
```

**Requirements:** Node >= 24.7.0

### TypeScript library

```sh
pnpm add vaultkeeper
```

`vaultkeeper`'s public API references Node's `Buffer` type (e.g. `SecretAccessor.read()`, `SignRequest`, `VerifyRequest`). Install `@types/node` as a devDependency so your project typechecks against it — it's declared as an optional peer dependency, but npm/pnpm/yarn do not install optional peers automatically, so you need to add it yourself:

```sh
pnpm add -D @types/node
```

**Supported TypeScript version:** tested against TypeScript 5.6.3–7.0.2 (the stated floor plus the latest release of the 5.x, 6.x, and 7.x majors). The guarantee is specifically that the shipped `.d.ts` files typecheck cleanly under the strict NodeNext consumer config below across that range — verified by a CI matrix (`packages/vaultkeeper/test/e2e/consumer-typecheck.test.ts`), so a future `.d.ts` change that breaks a tested version fails the build. The exact `compilerOptions` that matrix uses (verified known-good — copy these):

```jsonc
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "strict": true,
    "skipLibCheck": false,
    "noEmit": true,
    "types": [],
  },
}
```

`types: []` scopes ambient globals to none (a common strict-monorepo pattern), so install `@types/node` as shown above — the shipped `.d.ts` resolves `Buffer` through its own import rather than an ambient global. The output relies on `verbatimModuleSyntax`; a bare `npm install -D typescript` within the tested range is fine.

The package ships both ESM (`import`) and CommonJS (`require()`) builds. The `exports` map selects the correct build automatically, but consumers still need the standard ESM/CJS project setup (e.g. `"type": "module"` for ESM) — see the [TypeScript quick start](#typescript-quick-start) below for both forms.

### WASM SDK

The WASM SDK wraps the Rust core compiled to WebAssembly. It offers a similar high-level feature set to the TypeScript library, but the public API is not a drop-in replacement — some function signatures differ (e.g., `setup(secretName, secretValue, ...)` vs the TS library's `setup(secretName, options?)`).

```sh
pnpm add @vaultkeeper/wasm
```

**Requirements:** Node >= 24.7.0

## File store migration

Stop every process that can write to the store using an older release. Older
releases ignore the current store lock. Pass `--offline` to confirm that those
writers are stopped, then run `vaultkeeper migrate --offline` to apply the
upgrade. Add `--dry-run` to authenticate and count entries without changing
records or backups. Both modes use the first enabled
file backend's configured path, or the `file` directory under the selected
configuration directory. Use the store's existing passphrase. The former
default at `~/.vaultkeeper/file` is outside the migration.

In TypeScript, call `migrateFileStore({ configDir, dryRun, offline: true })` from
`vaultkeeper`. In Rust, call `FileBackend::migrate(dry_run, true)` after taking
the same offline precaution. Both return counts and keep the
unlocked store key and decrypted values in process for the operation only.

Store, delete, and both migration modes share an exclusive store lock.
Ordinary writes wait for the holder, while migration reports a busy store.
Abandoned locks from a previous process are reclaimed automatically when
its exit can be verified. A dry run changes only temporary lock state. The upgrade retains
encrypted originals in `.backup-v1` until replacements are authenticated from
disk. A retry uses authenticated backups for missing or damaged records and
cleans up all recovery copies before reporting success. A marked store refuses
unbound older ciphertext, including for recovery. If backup cleanup fails,
migration reports an error and can be retried. Delete removes recovery copies
for the requested secret before reporting success.

## CLI usage

Both the native Rust CLI and the Node.js CLI share the same command surface:

<!-- readme-example: skip - full command tour; `approve`/`exec`/`dev-mode` reference placeholder tool paths, not runnable verbatim -->

```sh
# Every command accepts a global `--config-dir <path>` (or the
# VAULTKEEPER_CONFIG_DIR env var) that isolates config, key material, and the
# `file` backend's secrets to that directory instead of the default
# ~/.config/vaultkeeper. Prefer it when experimenting or running in CI so you
# never touch (or clobber) your real configuration, e.g.:
#   vaultkeeper --config-dir ./vk-demo config init
#   vaultkeeper --config-dir ./vk-demo store --name MY_API_KEY

# Run preflight checks
vaultkeeper doctor

# Initialize configuration. With no --backend the Node CLI writes the safe,
# portable `file` backend (never your real OS keychain). Opt into the native
# store explicitly with --backend, e.g.:
vaultkeeper config init                      # safe default: file backend
vaultkeeper config init --backend keychain   # opt in to the macOS Keychain

# Show current configuration
vaultkeeper config show

# Store a secret (reads from stdin)
echo "my-secret-value" | vaultkeeper store --name MY_API_KEY

# Delete a secret
vaultkeeper delete --name MY_API_KEY

# Check and upgrade older entries in the file store
vaultkeeper migrate --offline --dry-run
vaultkeeper migrate --offline

# Enroll a signing key, then export its public half to pin/register elsewhere
vaultkeeper key create --name approval-signing-key --type ml-dsa-87
vaultkeeper key export --name approval-signing-key > approval.pub

# Sign an arbitrary challenge from stdin; stdout is exactly the detached
# signature (a compact JWS), so it is safe to redirect into a file. Feed the
# SAME bytes to sign and verify — here both read from `printf '%s'`. A
# here-string (`<<<`) or `echo` would append a trailing newline, so verify
# would see one more byte than sign signed and fail with exit 3.
CHALLENGE="hello-challenge"
printf '%s' "$CHALLENGE" | vaultkeeper sign --name approval-signing-key > sig

# List each backend's security capabilities (which can force a fresh, per-use
# human action). Add --json for a machine-readable array.
vaultkeeper backend capabilities

# Require a fresh, per-use human action (e.g. a YubiKey touch) for an operation.
# On a backend that cannot guarantee it, this fails before any credential is
# touched. Valid on store/delete/sign/exec.
printf '%s' "$CHALLENGE" | vaultkeeper sign --name approval-signing-key --require-presence-per-use > sig

# Verify a detached signature fully offline — only the public key, the payload
# on stdin, and the signature. Exit 0 = valid, 3 = did not verify.
printf '%s' "$CHALLENGE" | vaultkeeper verify --public-key approval.pub --signature sig

# Pre-approve an executable (TOFU): records its SHA-384 in the trust manifest
vaultkeeper approve --script /usr/local/bin/my-tool

# Enable (or disable) development mode for a script
vaultkeeper dev-mode enable --script /path/to/script

# Run a command with a secret injected into an env var (approve the caller first,
# above; see "Running in CI" below for the non-interactive form). By default the
# secret value is redacted from the command's stdout/stderr as `[REDACTED]` —
# pass --no-redact if you need to see the real output while debugging.
vaultkeeper exec --secret MY_API_KEY --env MY_API_KEY --caller /usr/local/bin/my-tool -- my-command --flag

# Rotate the encryption key (previous key stays valid during grace period)
vaultkeeper rotate-key

# Emergency key revocation (previous key invalidated immediately)
vaultkeeper revoke-key
```

The sign/verify sequence above, extracted as a runnable walkthrough (this fence
executes in CI — see the example-fence check — so the byte-identical-stdin rule
can't silently regress here):

```sh
CHALLENGE="hello-challenge"
vaultkeeper key create --name approval-signing-key --type ml-dsa-87
vaultkeeper key export --name approval-signing-key > approval.pub
printf '%s' "$CHALLENGE" | vaultkeeper sign --name approval-signing-key > sig
printf '%s' "$CHALLENGE" | vaultkeeper verify --public-key approval.pub --signature sig   # exit 0 = valid
```

### Running in CI

`vaultkeeper exec` requires approval the first time a caller requests a secret.
On an interactive terminal you are prompted `[y/N]`; with non-TTY stdin (CI,
Docker) there is no prompt, so approve the caller ahead of time — or approve a
single invocation with `--yes` (or `VAULTKEEPER_YES=1`). The `file` backend needs
no system credential store, which makes it a good fit for CI.

<!-- readme-example: skip - CI recipe using `$CI_SCRIPT`/`./deploy.sh` placeholders, not runnable verbatim -->

```sh
# Recommended: pre-approve the caller once, then exec runs unattended.
vaultkeeper approve --script "$CI_SCRIPT"
echo "$MY_SECRET" | vaultkeeper store --name MY_API_KEY
vaultkeeper exec --secret MY_API_KEY --env API_KEY --caller "$CI_SCRIPT" -- ./deploy.sh

# Or approve a single run non-interactively (records the caller for next time):
vaultkeeper exec --yes --secret MY_API_KEY --env API_KEY --caller "$CI_SCRIPT" -- ./deploy.sh
# equivalently: VAULTKEEPER_YES=1 vaultkeeper exec --secret MY_API_KEY ...
```

A caller whose contents changed since approval is never silently trusted — you
must re-approve it with `vaultkeeper approve --script <caller>`.

## TypeScript quick start

> [!NOTE]
> With no config file present, a bare `VaultKeeper.init()` — and `vaultkeeper config init` with no `--backend` — resolves to the safe, portable `file` backend on **every** platform. It never silently writes a secret to your real OS credential store, so copy-pasting this quick start is safe on macOS and Windows. To opt into the platform-native store (macOS Keychain, Windows DPAPI), pass an explicit config with that backend, or run `vaultkeeper config init --backend keychain` / `--backend dpapi`. Inspect `vault.activeBackendType` to confirm which backend an instance resolved to.

The example below uses ESM `import` syntax, which needs `"type": "module"` in your `package.json`
(a default `npm init -y` project is CommonJS and needs that field added). If you'd rather stay on
CommonJS, `require('vaultkeeper')` works unchanged — the package's `exports` map resolves to a CJS
build automatically; only the `import`/`await` syntax at the top level differs (wrap the body in an
`async function`, as CommonJS has no top-level `await`).

```ts
import { VaultKeeper } from 'vaultkeeper'

// 1. Initialize (runs doctor preflight checks)
//    With no config file, the backend resolves to the safe `file` backend on
//    every platform — never your real OS credential store. init() is a runtime,
//    in-memory operation: it loads built-in defaults and does NOT write a
//    config.json. To persist a config file on disk, use the CLI's
//    `vaultkeeper config init` (see "@vaultkeeper/cli").
const vault = await VaultKeeper.init()
console.log(vault.activeBackendType) // "file"

// Want your platform's native store (macOS Keychain, Windows DPAPI)? Opt in
// with an explicit config:
// const vault = await VaultKeeper.init({
//   config: {
//     version: 1,
//     backends: [{ type: 'keychain', enabled: true }],
//     keyRotation: { gracePeriodDays: 7 },
//     defaults: { ttlMinutes: 60, trustTier: 3 },
//   },
// })
// From the CLI, the equivalent is: vaultkeeper config init --backend keychain

// 2. Store a secret in the configured backend
await vault.store('MY_API_KEY', 'my-secret-value')

// 3. Mint a JWE token for the stored secret. `setup()` requires an explicit
//    executable-trust choice — exactly one of `executablePath` (Trust On First
//    Use verification) or `{ skipTrust: true }` (development opt-out); the type
//    system enforces this. `{ skipTrust: true }` is used here so the snippet is
//    safe to re-run. In PRODUCTION bind a STABLE `executablePath` (a released
//    binary, or `process.execPath` to trust the Node runtime) — NOT
//    `process.argv[1]` for a compiled entry point, whose hash changes on every
//    rebuild and throws `IdentityMismatchError` on the next run (see "Trust and
//    identity" / "Development mode").
const jwe = await vault.setup('MY_API_KEY', { skipTrust: true })

// 4. Authorize: decrypt and validate the token
const { token, vaultResponse } = await vault.authorize(jwe)

// 5a. Delegated fetch — inject the secret and redact it from response metadata
const { response: httpResponse } = await vault.fetch(token, {
  url: 'https://api.example.com/data',
  headers: { Authorization: 'Bearer {{secret}}' },
})

// 5b. Delegated exec — secret injected via env var, never on the command line
//     Avoid putting secrets in `args` — process arguments are visible via `ps`.
const { result } = await vault.exec(token, {
  command: 'my-api-client',
  args: ['--use-env-token'],
  env: { MY_API_TOKEN: '{{secret}}' },
})

// 5c. Controlled direct access — buffer is zeroed after the callback returns.
// read() passes the callback's return value through, so you can derive a value
// (e.g. a header string or a hash) inside the callback and capture it. Never
// return the raw `buf` itself — it is zeroed before read() returns.
const accessor = vault.getSecret(token)
const authHeader = accessor.read((buf) => `Bearer ${buf.toString('utf8')}`)
```

## Storing secrets

Before calling `setup()`, the secret must exist in the backend. There are three ways to populate it.

**CLI:**

```sh
echo "my-secret-value" | vaultkeeper store --name MY_API_KEY
```

`store` accepts UTF-8 text and rejects malformed input. By default, it removes one final LF or CRLF
from stdin, so line-oriented commands such as `echo` work naturally. All other trailing characters
are preserved. Use `store --raw` to preserve the final line ending too. Both modes read from stdin
and reject empty or whitespace-only values.

**TypeScript API:**

```ts
import { BackendRegistry } from 'vaultkeeper'

// Create a backend instance and store the secret
const backend = BackendRegistry.create('file')
await backend.store('MY_API_KEY', 'my-secret-value')
```

**Test helper (in-memory, no OS dependencies):**

```ts
import { TestVault } from '@vaultkeeper/test-helpers'

const vault = await TestVault.create()
await vault.store('MY_API_KEY', 'my-secret-value')
// TestVault.setup() defaults to the development-only skipTrust opt-out so tests
// stay hermetic (no real executable to hash).
const jwe = await vault.setup('MY_API_KEY')
```

## WASM SDK quick start

The WASM SDK exposes lower-level APIs than the TypeScript library's delegated patterns. Methods like `store()` and `retrieve()` handle raw secret values directly — use the delegated access patterns (fetch/exec) from the TypeScript library when you need to avoid exposing secrets in application memory.

**The WASM SDK always uses the file backend.** It reads the first enabled `file` entry in `backends` to select that entry's configured storage path, or uses the ordinary `<configDir>/file` directory when no file path is configured. It does not route secret operations to the platform-default credential store (Keychain, DPAPI, `secret-tool`) or to other configured backend types — secrets are always stored in the AES-256-GCM encrypted file backend regardless of platform.

**`setup()` does not read from the backend.** `vault.setup(secretName, secretValue, options)` mints a JWE directly from the `secretValue` argument you pass in — it never calls `store()`/`retrieve()` or looks at anything already persisted under `secretName`. This diverges from the TypeScript library's `vault.setup(secretName, options?)`, which has no `secretValue` parameter at all and always reads the current value from the configured backend. `store()` and `setup()` are independent operations here — calling `store()` first has no effect on what `setup()` encapsulates.

```ts
import { createVaultKeeper } from '@vaultkeeper/wasm'

const vault = await createVaultKeeper()

// Mint a JWE token directly from a value you already have — setup() does not
// read from the backend (see above), so no prior store() call is needed.
const jwe = await vault.setup('MY_API_KEY', 'my-secret-value', {
  executablePath: process.execPath,
})

// Authorize: decrypt and validate. The result's `claims` never contain the
// raw secret — read it exactly once through the one-time accessor.
const result = await vault.authorize(jwe)
const apiKey = result.secret.read((value) => value)

// store()/retrieve() are a separate, independent file-backend API — useful
// when you want the WASM SDK to persist a secret for later retrieval, but
// note that setup() above will not read what you stored here.
await vault.store('MY_API_KEY', apiKey)
const retrieved = await vault.retrieve('MY_API_KEY')
console.log(retrieved === apiKey) // true — same value, via the independent store()/retrieve() path

// Rotate or revoke keys
await vault.rotateKey()
await vault.revokeKey()

// Clean up
vault.dispose()
```

### `VaultKeeper` methods (`@vaultkeeper/wasm`)

| Method                                    | Kind  | Description                                                                   |
| ----------------------------------------- | ----- | ----------------------------------------------------------------------------- |
| `static create(options?, configDir?)`     | Async | Create an instance. `createVaultKeeper()` is also available.                  |
| `doctor()`                                | Async | Run preflight checks.                                                         |
| `setup(secretName, secretValue, options)` | Async | Mint a JWE token from a secret value.                                         |
| `authorize(jwe)`                          | Async | Validate a JWE and return claims, a response, and a one-time secret accessor. |
| `rotateKey()`                             | Async | Rotate the token key and keep the previous key during grace.                  |
| `revokeKey()`                             | Async | Replace the token key and retire existing keys immediately.                   |
| `config()`                                | Sync  | Get the current configuration.                                                |
| `store(id, secret)`                       | Async | Store a secret via the file backend.                                          |
| `retrieve(id)`                            | Async | Retrieve a secret via the file backend.                                       |
| `delete(id)`                              | Async | Delete a secret via the file backend.                                         |
| `dispose()`                               | Sync  | Free the underlying WASM resources.                                           |

## Backends

The first enabled backend in the configuration is used.

| Type          | Platform | Notes                                          |
| ------------- | -------- | ---------------------------------------------- |
| `keychain`    | macOS    | macOS Keychain (built-in)                      |
| `dpapi`       | Windows  | Windows DPAPI (built-in)                       |
| `secret-tool` | Linux    | `libsecret` / `secret-tool` (built-in)         |
| `file`        | All      | AES-256-GCM encrypted file fallback (built-in) |
| `1password`   | All      | 1Password `op` CLI (plugin)                    |
| `yubikey`     | All      | YubiKey `ykman` (plugin)                       |

### Presence-per-use

A backend advertises whether its configured instance forces a **fresh, per-use human action** —
`presencePerUse` — meaning every keyed operation requires a distinct touch/biometric that can never be
satisfied from a cached or session unlock. Inspect it with `vaultkeeper backend capabilities` (or
`VaultKeeper.getActiveBackendCapabilities()`), and require it for an operation with
`--require-presence-per-use` / `requirePresencePerUse: true`. A YubiKey slot with a touch policy and
1Password in `per-access` mode qualify; `file`/`keychain`/`dpapi`/`secret-tool` do not. See the
[library README](packages/vaultkeeper/README.md#presence-per-use-require-a-fresh-human-action) for the
per-backend truth basis and the cached-OS-unlock caveat.

## Unlocking file stores

The file backend's key never rests as a plain file. It is wrapped under a passphrase
(Argon2id, then AES-256-GCM) and read back with the same passphrase. Set `VAULTKEEPER_PASSPHRASE`
in the environment of the process that opens the store; the TypeScript library, the native CLI and
the WASM SDK read the same wrapped format. A missing or wrong passphrase raises
`BackendLockedError` and never replaces the key.

For development only, `VAULTKEEPER_DEV_PLAIN_KEY=1` permits a plain key file. `doctor` warns while
it is set. A plain key left by an earlier version needs that flag until the store is re-created
under a passphrase.

Each stored entry is bound to its own id, so an entry copied under another name does not open.
Reading an older entry fails with instructions to stop older writers and run
`vaultkeeper migrate --offline`.

## Platforms

The **zero-config default is the `file` backend on every platform** — a bare `VaultKeeper.init()` or `vaultkeeper config init` (no `--backend`) never silently writes to your real OS credential store. Each platform additionally offers a native credential store you can **opt into** explicitly (`--backend <type>`, or an explicit config):

| Platform | Zero-config default | Native store (opt-in) | Opt-in dependencies                                              |
| -------- | ------------------- | --------------------- | ---------------------------------------------------------------- |
| macOS    | `file`              | `keychain`            | `security` (built-in)                                            |
| Windows  | `file`              | `dpapi`               | PowerShell (built-in)                                            |
| Linux    | `file`              | `secret-tool`         | `libsecret` / `secret-tool` (`sudo apt install libsecret-tools`) |
| Any      | `file`              | —                     | None (AES-256-GCM encrypted file, no OS credential store needed) |

The `file` backend works on all platforms and requires no system dependencies, which is why it is the safe default and a good fit for CI, Docker, and environments without a native credential store. With no explicit `path` configured, it stores secrets under `<configDir>/file/` — the same resolved config directory (`~/.config/vaultkeeper` by default, overridable via `--config-dir`/`VAULTKEEPER_CONFIG_DIR`) that holds `config.json` and key material, so everything lives in one discoverable place. Set `"path"` on the backend config to store secrets elsewhere instead.

To use the native Linux credential store instead, install `secret-tool` (`sudo apt install libsecret-tools`) and set `"type": "secret-tool"` in your config.

> **Upgrading from before this default changed:** the `file` backend's default storage directory moved from `$HOME/.vaultkeeper/file` to `<configDir>/file`. When vaultkeeper uses the machine-default config directory, existing secrets at the old location remain readable through `retrieve`/`exists`, and `list` combines both locations. With a custom config directory (`VAULTKEEPER_CONFIG_DIR` or `configDir`), the old location is not read or changed; move those secrets into `<configDir>/file` or point the backend's `path` at the old directory. With the machine-default config directory, `delete` clears the requested id from both locations so removing a current credential cannot reveal a retired value; if the old location cannot be read or unlinked, the id is still removed and suppressed and the error is then reported. If the current entry is a link (or other non-regular file), `delete` refuses it without touching it, but first suppresses and, where possible, removes the old-location copy; remove the link, then run delete again. `store` always writes to the new location; nothing at the old location is migrated automatically.

## Access patterns

> **These are TypeScript-library methods.** `fetch()`, `exec()`, `getSecret()`, and `sign()`/`verify()`
> below are methods on the `vaultkeeper` (TS library) `VaultKeeper` class. The
> [`@vaultkeeper/wasm`](#wasm-sdk-quick-start) SDK does **not** provide these delegated patterns — it
> exposes a different, lower-level surface (`store()`/`retrieve()` and a `setup()`/`authorize()` pair
> with different signatures; see [WASM SDK quick start](#wasm-sdk-quick-start)). Reach for the TS
> library when you need the delegated patterns that keep raw secrets out of application memory.

### Delegated fetch

The secret is substituted for every `{{secret}}` placeholder in `url`, `headers`, and `body` before the request is sent. `VaultKeeper.fetch()` rejects HTTP redirects with `FetchError`, including same-origin redirects and requests without placeholders. The returned response and its clones preserve `status`, `ok`, `redirected`, response headers, `statusText`, and the body stream. Redaction of substituted secrets from header values and `statusText` is best-effort. These whole-secret forms are replaced with `[REDACTED]`: the raw value, Latin-1, URL/percent encodings, base64/base64url (including Basic credentials), hex, JSON-escaped, and the value with surrounding whitespace trimmed. Each form is also built from the value's `trim()`, `trimStart()`, and `trimEnd()` forms, and from the same forms stripped with a wider class (adding NUL, U+001C–U+001F, and U+0085: a deliberate superset, since Python's `str.strip()` strips U+001C–U+001F and U+0085, Rust's `trim()` and Go's `strings.TrimSpace` strip U+0085, and NUL is added defensively). A secret whose stripped core is very short causes broad over-redaction, which fails safe. The same forms are redacted from a `FetchError` message, and a request header that Fetch rejects is reported by name with a fixed message, never with its value. Because the URL parser removes tab, CR, and LF from a URL and strips C0 controls and spaces at its ends, the secret with those characters removed is redacted too, so a secret stored with a trailing newline can still be sent in a query string. Because an http(s) URL path turns `\` into `/`, that form with each `\` replaced by `/` is redacted as well. Other URL-parser rewrites, such as resolving `.` and `..` path segments and lowercasing the host, are not covered. A base64 token whose decoded bytes contain the secret, and an IDNA (punycode) hostname label whose Unicode form contains it, are replaced whole. A header whose name contains a secret is dropped. A server that transforms or truncates the secret, or splits it across headers, is not covered. `url` is the request URL template with each placeholder shown as `[REDACTED]`, meant for diagnostics. The body is streamed as received and is not redacted: it may contain data the server echoes.

```ts
const { response } = await vault.fetch(token, {
  url: 'https://api.example.com/endpoint',
  method: 'POST',
  headers: { Authorization: 'Bearer {{secret}}' },
  body: JSON.stringify({ key: '{{secret}}' }),
})
```

### Delegated exec

The secret is substituted for every `{{secret}}` placeholder in `env` values before the process is spawned. Secret placeholders are **not supported** in `command` or `args` — `exec()` throws `ExecError` if one appears there. Process arguments are visible to other users via `ps` and are often collected in logs and telemetry, so inject secrets via `env` instead.

The returned `stdout`/`stderr` is **redacted by default**: every occurrence of an injected secret value, or of its `trim()`, `trimStart()`, or `trimEnd()` form (also stripped with the wider class above), in the captured output is replaced with `[REDACTED]`, so the raw secret never appears in the return value even if the spawned command echoes it. Pass `redact: false` to receive raw, unredacted output — only when a caller genuinely needs it, since that forfeits the guarantee.

```ts
const { result } = await vault.exec(token, {
  command: 'my-tool',
  args: ['run', '--config', '/etc/my-tool/config.yaml'],
  env: { API_KEY: '{{secret}}' },
  cwd: '/tmp',
})
console.log(result.stdout, result.exitCode) // any echoed secret shows as [REDACTED]
```

### Controlled direct access

A single-use accessor wraps the secret in a `Buffer`. The buffer is zeroed immediately after the callback returns. Calling `read()` a second time throws.

```ts
const accessor = vault.getSecret(token)
accessor.read((buf) => {
  // buf is a temporary Buffer — do not store it
  sendToSdk(buf.toString('utf8'))
})
```

### Sign and verify

Signing keys are a **distinct resource from secrets**. A signing key's private half never flows through `store()`/`retrieve()`/`fetch()`/`exec()` or a capability token's claims — the backend generates the key, exposes only its public half, and performs each signature itself, so the key never leaves the backend. `verify()` is a **static** method that checks a detached signature against public key material and needs no `VaultKeeper` instance, backend, secret, or token.

The end-to-end flow — enroll a key, export its public half, sign an arbitrary caller-supplied payload, and verify:

```ts
// 1. Enroll a signing key (backend-side; only the `file` backend supports this today)
const { publicKeyPem, kid } = await vault.createSigningKey('approval-signing-key', 'ML-DSA-87')

// 2. Export the SPKI PEM public key any time, to pin/register with a verifier
const pub = await vault.exportPublicKey('approval-signing-key')

// 3. Sign an arbitrary payload. authorizeSigningKey() mints a capability token
//    that carries only { kid, backendRef, keyType } — never key material.
const token = await vault.authorizeSigningKey('approval-signing-key')
const { result } = await vault.sign(token, { payload: 'gate1:abc123:1706000000' })
console.log(result.jws) // detached compact JWS: <protected>..<signature>

// 4. Verify, fully offline — only the payload, the JWS, and the public key
const isValid = await VaultKeeper.verify({
  payload: 'gate1:abc123:1706000000',
  jws: result.jws,
  publicKey: pub.publicKeyPem,
})
```

**Signature format (stable, documented, third-party-verifiable).** The output is a detached-payload Compact JWS — the three-tuple is:

- **algorithm** — `ML-DSA-87` (FIPS 204, the CNSA 2.0 post-quantum signature parameter set); the algorithm registry uses fully-specified JOSE identifiers. Classical signature algorithms (Ed25519, ECDSA, RSA) are not supported. Signing requires Node.js 24.7 or newer.
- **encoding** — base64url, no padding ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)).
- **detachment** — detached payload via [RFC 7797](https://www.rfc-editor.org/rfc/rfc7797) `b64:false`, `crit:["b64"]`; the serialization is `<protected>..<signature>` with the payload omitted.

Any standards-compliant JOSE library can verify a vaultkeeper signature given the payload and the public key, with no dependency on vaultkeeper. `verify()` returns `false` for a signature that does not check out — a tampered payload, the wrong key, or a malformed JWS — and throws `InvalidKeyMaterialError` only when the public key itself is unparseable (an operational fault, distinct from a bad signature).

A backend that does not implement the signing contract fails with a typed `SigningNotSupportedError` naming the backends that do — signing is never silently emulated.

**End-to-end — enroll a key, sign, export, verify.** A complete round-trip, runnable as written:

```ts
import { VaultKeeper } from 'vaultkeeper'

const vault = await VaultKeeper.init()

// 1. Enroll a signing key. The private half is generated inside the backend
//    (the `file` backend supports signing today) and never leaves it.
await vault.createSigningKey('approval-signing-key', 'ML-DSA-87')

// 2. Sign an arbitrary payload. authorizeSigningKey() mints a signing-key
//    capability token that carries no key material; sign() returns a detached
//    compact JWS.
const payload = 'order-42:refund:1999'
const token = await vault.authorizeSigningKey('approval-signing-key')
const { result } = await vault.sign(token, { payload })

// 3. Export the SPKI PEM public key to pin/register with a verifier.
const pub = await vault.exportPublicKey('approval-signing-key')

// 4. Verify offline — only the payload, the JWS, and the public key. Static:
//    no vault instance, backend, secret, or token needed.
const isValid = await VaultKeeper.verify({
  payload,
  jws: result.jws,
  publicKey: pub.publicKeyPem,
})
console.log(isValid) // true
```

> **Note on `@vaultkeeper/wasm`:** `sign()`/`verify()` are TypeScript-library methods and are not part
> of the WASM SDK's surface. Relatedly, the two SDKs treat `executablePath` differently: this library's
> `setup()` **verifies** executable identity (TOFU — it hashes the binary and checks the trust
> manifest), while the WASM SDK records `executablePath` as a non-enforcing **claim label** only, with
> no hashing or verification. See [#165](https://github.com/mike-north/vaultkeeper/issues/165) for that
> parity gap.

## Doctor / preflight

`VaultKeeper.init()` runs preflight checks automatically. How doctor scopes those checks depends on whether it is given a backend set:

By default, `VaultKeeper.doctor()` / `runDoctor()` (called with no options) treats the platform-native tooling check as **required** — `security` on macOS, `powershell` on Windows, `secret-tool` on Linux — so a missing native tool can make `result.ready` false even on a file-only config. The plugin-backend tool checks (`op`, `ykman`) are informational (warnings, never failing `ready`). When doctor is **scoped** to specific backends via `{ backends }` or `{ configDir }` (as `VaultKeeper.init()` does), only the tooling for those backends is required and the rest become informational — so `init()` on a file-only config does not fail readiness for a missing `security`/`secret-tool`.

To run checks without initializing:

```ts
import { VaultKeeper, runDoctor } from 'vaultkeeper'

// Via the class
const result = await VaultKeeper.doctor()

// Or standalone
const result = await runDoctor()

console.log(result.ready) // boolean
console.log(result.checks) // PreflightCheck[]
console.log(result.warnings) // string[]
console.log(result.nextSteps) // string[]
```

Pass `skipDoctor: true` to bypass preflight on init:

```ts
const vault = await VaultKeeper.init({ skipDoctor: true })
```

## Key rotation

Keys are AES-256-GCM. After rotation the previous key remains valid for decryption for the duration of the configured grace period. JWEs presented during the grace period include a `rotatedJwt` in the `VaultResponse` — persist the new token to avoid breakage after the grace period expires.

```ts
// Rotate — previous key stays valid for gracePeriodDays
await vault.rotateKey()

// After authorize(), check whether to persist a new token
const { token, vaultResponse } = await vault.authorize(jwe)
if (vaultResponse.rotatedJwt !== undefined) {
  await persistToken(vaultResponse.rotatedJwt)
}

// Emergency revocation — previous key invalidated immediately
await vault.revokeKey()
```

Key material is persisted across processes. When `VaultKeeper` loads its configuration from the config directory (the CLI's normal mode — no injected `config` or `backend`), the encryption keys are written there, encrypted at rest with AES-256-GCM under an owner-only (`0600`) wrapping key. This means a token minted by one CLI process stays authorizable by a later process within its validity window, and the rotation grace period is enforced across invocations: `rotate-key` run twice while the previous key is still in its grace period fails the second time with `RotationInProgressError`. Instances created with an injected `config` or `backend` keep keys in memory only, so tests and embedders stay hermetic.

On Unix, the native CLI and Node/WASM SDK create new key files with mode `0600` before writing any key bytes. The file backend's key (`file/.key`) is written to a fresh staging file and published by atomic rename. On macOS that staging file is also created without inheriting ACL grants from the storage directory. The wrapping key (`.keys.wrap`) and signing keys are published without replacing an existing file and rely on their `0600` creation mode only: on macOS they can still inherit an ACL entry from the storage directory. Use storage directories controlled by the vault owner, without inheritable ACLs. Reads preserve existing key files. If `.keys.wrap` or `file/.key` has broader permissions, restrict it to `0600`, check its ACL, and treat the key as potentially exposed.

## Trust tiers

Executable identity is verified during `setup()` by hashing the executable (SHA-384) and checking that hash against a local trust manifest — this is a **TOFU (Trust On First Use)** model, not a package-registry or transparency-log lookup. `setup()` requires an explicit executable-trust choice and never skips verification by default: pass `executablePath` (the calling executable's real path) to verify it. Hashing is skipped — and identity is treated as unverified — only when you deliberately opt out with `{ skipTrust: true }` or when the executable has been registered via `setDevelopmentMode()`; see [Development mode](#development-mode). When an `executablePath` is verified, `setup()` produces one of three outcomes:

- **Not yet approved** — first encounter with this executable path. The hash is recorded in the trust manifest so the same binary is recognized next time.
- **Approved** — the executable's current hash matches what's recorded in the trust manifest (via `vaultkeeper approve --script <path>` or a prior `setup()` call).
- **Mismatch** — the executable's current hash differs from what's recorded (the binary was rebuilt or replaced). `setup()` throws `IdentityMismatchError`; re-approve with `vaultkeeper approve --script <caller>`.

> **Choose a stable anchor for `executablePath` — do not use `process.argv[1]` for a compiled or bundled entry point.** Because verification is a content hash, binding to a dev build target means the FIRST run records the hash and the NEXT run (after any source edit + recompile) hits the **Mismatch** case above and throws `IdentityMismatchError`. In production point `executablePath` at a **stable** artifact — a released/installed binary (e.g. `/usr/local/bin/my-tool`), or `process.execPath` to trust the Node runtime itself. For a local caller you rebuild frequently but still want to verify, use [Development mode](#development-mode) rather than `skipTrust`. The trust choice is also type-enforced: `SetupOptions` requires exactly one of `executablePath` or `skipTrust: true`, so `setup('NAME')` and `setup('NAME', {})` are compile-time errors.

A `trustTier` value (`1`, `2`, or `3`) can also be attached to the resulting token as a policy label, independent of the TOFU check above.

> **Note:** `trustTier` is recorded in the token claims as a label only — it does not select or change which verification mechanism runs; every `setup()` call that actually hashes the executable (i.e. not a dev-mode call, see above) applies the same TOFU check regardless of the `trustTier` value passed. Tier `1` is reserved for a possible future Sigstore-based verification path; the codebase contains a Sigstore integration point, but it is currently a stub that always falls through to the TOFU check — no executable is verified via Sigstore or any package registry today. Tier `2` does not correspond to a registry signature check either; it is simply the "hash found in the trust manifest" case of the same TOFU model as tier `3`.

Pass `trustTier` in setup options to set that policy label:

```ts
const jwe = await vault.setup('MY_API_KEY', {
  executablePath: '/usr/local/bin/my-tool',
  trustTier: 3,
})
```

## Development mode

Development mode bypasses TOFU identity verification for listed executables — useful for local workflows where the binary changes frequently.

```ts
await vault.setDevelopmentMode('/path/to/my-dev-tool', true)

// Or opt out of verification for a single call with the explicit, greppable
// escape hatch. Development only — a token minted this way carries no
// executable identity binding, so any process holding the JWE can redeem it.
const jwe = await vault.setup('MY_API_KEY', { skipTrust: true })
```

## Testing

The `@vaultkeeper/test-helpers` package provides an in-memory backend and a pre-configured `TestVault` for fast, hermetic tests with zero system dependencies:

```sh
pnpm add -D @vaultkeeper/test-helpers
```

```ts
import { TestVault } from '@vaultkeeper/test-helpers'

const vault = await TestVault.create()
await vault.store('MY_SECRET', 'hunter2')

const jwe = await vault.setup('MY_SECRET')
const { token } = await vault.keeper.authorize(jwe)
const { result } = await vault.keeper.exec(token, {
  command: 'echo',
  args: ['done'],
  env: { SECRET: '{{secret}}' },
})
```

`TestVault` uses an in-memory backend — no OS keychain, no file system, no doctor checks.

### Testing your own code

Application code that calls `VaultKeeper.init()` internally can't be swapped onto a test backend. Structure your code to accept a `VaultKeeper` instance instead — production passes the real one, tests pass the `keeper` from a `TestVault` instance (`const { keeper } = await TestVault.create()`).

**Before** — the function constructs its own `VaultKeeper`, so a test can only exercise it against a real backend:

```ts
// src/build-auth-header.ts
import { VaultKeeper } from 'vaultkeeper'

export async function buildAuthHeader(secretName: string): Promise<string> {
  const vault = await VaultKeeper.init() // always the real backend + doctor checks
  // Production code should pass `{ executablePath: process.argv[1] }` to enforce
  // executable trust; this dependency-injection example uses the development-only
  // `skipTrust` opt-out so the test below stays hermetic.
  const jwe = await vault.setup(secretName, { skipTrust: true })
  const { token } = await vault.authorize(jwe)
  const accessor = vault.getSecret(token)
  let header = ''
  accessor.read((buf) => {
    header = `Bearer ${buf.toString('utf8')}`
  })
  return header
}
```

**After** — the `VaultKeeper` instance is a parameter, so the caller decides which vault to use:

```ts
// src/build-auth-header.ts
import type { VaultKeeper } from 'vaultkeeper'

export async function buildAuthHeader(vault: VaultKeeper, secretName: string): Promise<string> {
  // Production code should pass `{ executablePath: process.argv[1] }` to enforce
  // executable trust; this dependency-injection example uses the development-only
  // `skipTrust` opt-out so the test below stays hermetic.
  const jwe = await vault.setup(secretName, { skipTrust: true })
  const { token } = await vault.authorize(jwe)
  const accessor = vault.getSecret(token)
  let header = ''
  accessor.read((buf) => {
    header = `Bearer ${buf.toString('utf8')}`
  })
  return header
}
```

Production call site is unchanged apart from passing the vault along:

```ts
import { VaultKeeper } from 'vaultkeeper'
import { buildAuthHeader } from './build-auth-header.js'

const vault = await VaultKeeper.init()
const header = await buildAuthHeader(vault, 'MY_API_KEY')
```

Test with the `keeper` from a `TestVault` instance in place of the real vault:

```ts
// test/build-auth-header.test.ts
import { describe, expect, it } from 'vitest'
import { TestVault } from '@vaultkeeper/test-helpers'
import { buildAuthHeader } from '../src/build-auth-header.js'

describe('buildAuthHeader', () => {
  it('formats the stored secret as a Bearer token', async () => {
    const { keeper, backend } = await TestVault.create()
    await backend.store('MY_API_KEY', 'test-key-123')

    const header = await buildAuthHeader(keeper, 'MY_API_KEY')

    expect(header).toBe('Bearer test-key-123')
  })
})
```

### Injecting a backend directly

For cases where `TestVault` doesn't fit — e.g. an embedder that already has a `SecretBackend` instance — pass it via `VaultKeeperOptions.backend`. This skips both the global `BackendRegistry` and hand-assembling a full `VaultConfig`:

```ts
import { VaultKeeper } from 'vaultkeeper'
import { InMemoryBackend } from '@vaultkeeper/test-helpers'

const backend = new InMemoryBackend()
const vault = await VaultKeeper.init({ backend, skipDoctor: true })

await vault.store('MY_SECRET', 'hunter2')
// Embedder/test context: skip executable-trust verification. Pass
// `{ executablePath }` instead in production to enforce it.
const jwe = await vault.setup('MY_SECRET', { skipTrust: true })
```

See the `backend` option's JSDoc for how it interacts with `config`/`configDir`.

## Configuration

Config is loaded from `~/.config/vaultkeeper/config.json` by default. Override with `configDir` in init options or supply `config` directly.

```json
{
  "version": 1,
  "backends": [
    { "type": "keychain", "enabled": true },
    { "type": "file", "enabled": false, "path": "~/.config/vaultkeeper/secrets.enc" }
  ],
  "keyRotation": {
    "gracePeriodDays": 7
  },
  "defaults": {
    "ttlMinutes": 60,
    "trustTier": 3
  },
  "developmentMode": {
    "executables": ["/usr/local/bin/my-dev-tool"]
  }
}
```

## Setup options

You must make an explicit executable-trust choice — provide exactly one of
`executablePath` (verify the caller) or `skipTrust: true` (development-only opt-out).
Supplying neither, or both, throws `ExecutableTrustRequiredError`. The remaining fields
are optional; omitting `useLimit` defaults it to `null` (unlimited uses) rather than
single-use.

```ts
const jwe = await vault.setup('SECRET_NAME', {
  executablePath: '/path/to/caller', // verify the calling executable (TOFU)
  // skipTrust: true,                 // OR deliberately skip verification (dev only) — mutually exclusive
  ttlMinutes: 30, // token TTL (default: from config)
  useLimit: 1, // null for unlimited (the default when omitted)
  trustTier: 3,
  backendType: 'keychain',
})
```

> [!IMPORTANT]
> **What counts as a "use".** `useLimit` bounds the number of times a JWE can be
> **authorized** — i.e. calls to `vault.authorize(jwe)` — **not** the number of
> delegated `fetch()`/`exec()`/`getSecret()` calls. Each `authorize(jwe)`
> consumes one use and returns a `CapabilityToken`; the delegated-access methods
> take that already-authorized token and do **not** consume a further use. So
> with `useLimit: 1` you may call `authorize(jwe)` **once**, then run as many
> `exec()`/`fetch()` calls as you like against the resulting token — only a
> **second** `authorize(jwe)` throws `UsageLimitExceededError`. Size `useLimit`
> to how many times the JWE itself will be redeemed, not to how many downstream
> operations each redemption performs.

## Error types

All errors extend `VaultError`. The `@vaultkeeper/wasm` package exports and throws a subset of this hierarchy (see the "In `@vaultkeeper/wasm`" column) — errors tied to platform credential-store integration or executable-identity checks that don't apply to the WASM SDK's file-backend-only, lower-level surface are TS-library-only.

| Class                          | When thrown                                                                                                                                                 | In `@vaultkeeper/wasm` |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------: |
| `BackendLockedError`           | Keychain or credential store is locked                                                                                                                      |    TS-library-only     |
| `DeviceNotPresentError`        | Required hardware device not connected                                                                                                                      |    TS-library-only     |
| `AuthorizationDeniedError`     | User denied an OS permission dialog                                                                                                                         |    TS-library-only     |
| `BackendUnavailableError`      | No configured backend is reachable                                                                                                                          |    TS-library-only     |
| `PluginNotFoundError`          | A required plugin binary is not installed                                                                                                                   |    TS-library-only     |
| `SecretNotFoundError`          | Secret does not exist in the backend                                                                                                                        |          Yes           |
| `TokenExpiredError`            | JWE has passed its `exp` claim                                                                                                                              |          Yes           |
| `KeyRotatedError`              | Key exited grace period; JWE is permanently unreadable                                                                                                      |          Yes           |
| `KeyRevokedError`              | Key was explicitly revoked                                                                                                                                  |          Yes           |
| `TokenRevokedError`            | Token has been blocked (e.g. single-use token already consumed)                                                                                             |          Yes           |
| `UsageLimitExceededError`      | Token presented more times than its `use` limit allows                                                                                                      |          Yes           |
| `IdentityMismatchError`        | Executable hash changed since TOFU approval                                                                                                                 |    TS-library-only     |
| `ExecutableTrustRequiredError` | `setup()` called without an explicit executable-trust choice (neither `executablePath` nor `skipTrust: true`, or both)                                      |    TS-library-only     |
| `ExecError`                    | `exec()` request was invalid (e.g. `{{secret}}` in the `command` or `args` field) or the command could not be started (not found or failed to spawn)        |    TS-library-only     |
| `InvalidTokenError`            | JWE could not be decrypted or validated (e.g. structurally malformed, tampered, or failed decryption)                                                       |          Yes           |
| `AccessorConsumedError`        | `SecretAccessor.read()` called after already consumed                                                                                                       |          Yes           |
| `InvalidAlgorithmError`        | `createSigningKey()` with an unsupported signing algorithm (fully-specified JOSE identifiers; only `ML-DSA-87` today)                                       |    TS-library-only     |
| `InvalidKeyMaterialError`      | `verify()` given an unparseable public key (an operational fault, distinct from a signature that simply does not verify)                                    |    TS-library-only     |
| `SigningKeyNotFoundError`      | A named signing key does not exist; distinct from `SecretNotFoundError` (signing keys occupy their own namespace)                                           |    TS-library-only     |
| `SigningKeyAlreadyExistsError` | `key create` was asked to enroll a signing key whose name already exists; enrollment never overwrites (that would break pinned public keys)                 |    TS-library-only     |
| `SigningNotSupportedError`     | The active backend does not implement the signing contract; names the built-in backend that does (`file`) — a custom backend may implement `SigningBackend` |    TS-library-only     |
| `SetupError`                   | Required system dependency missing or incompatible at init                                                                                                  |    TS-library-only     |
| `FilesystemError`              | Config directory not readable or writable                                                                                                                   |    TS-library-only     |
| `RotationInProgressError`      | `rotateKey()` called while previous key is still in grace period                                                                                            |          Yes           |

## Architecture

vaultkeeper is a polyglot monorepo with TypeScript and Rust implementations sharing the same crypto primitives and wire format:

| Component          | Package                           | Description                                                             |
| ------------------ | --------------------------------- | ----------------------------------------------------------------------- |
| Rust core          | `vaultkeeper-core` (crate)        | All business logic, crypto (JWE, AES-256-GCM), backends, key management |
| Native CLI         | `vaultkeeper-cli` (crate)         | Standalone binary using clap                                            |
| WASM bindings      | `vaultkeeper-wasm` (crate)        | wasm-bindgen wrapper over core                                          |
| TypeScript library | `vaultkeeper` (npm)               | Pure TypeScript implementation                                          |
| WASM SDK           | `@vaultkeeper/wasm` (npm)         | Node.js wrapper around the WASM binary                                  |
| Node.js CLI        | `@vaultkeeper/cli` (npm)          | CLI using the TypeScript library                                        |
| Conformance tests  | `vaultkeeper-conformance` (crate) | Data-driven tests ensuring both CLIs match                              |

JWE tokens created by the Rust core and the TypeScript library are wire-compatible — a token minted by one can be decrypted by the other.

## License

MIT
