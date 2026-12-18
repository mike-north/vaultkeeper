# @vaultkeeper/wasm

WASM-backed [vaultkeeper](https://www.npmjs.com/package/vaultkeeper) SDK for Node.js. Wraps the
Rust `vaultkeeper-core` compiled to WebAssembly, with a Node.js host platform bridge for file I/O
and subprocess execution.

The public API is not a drop-in replacement for the TypeScript library — some function signatures
differ (e.g. `setup(secretName, secretValue, ...)` here, vs. the TS library's
`setup(secretName, options)`).

**`setup()` does not read from the backend.** This package's `setup(secretName, secretValue, options)`
mints a JWE directly from the `secretValue` argument — it never calls `store()`/`retrieve()` or reads
whatever is already persisted under `secretName`. The TS library's `setup(secretName, options)` has
no `secretValue` parameter at all and always reads the current value from the configured backend.
`store()` and `setup()` are independent operations here; calling `store()` first has no effect on
what `setup()` encapsulates.

## Installation

```sh
pnpm add @vaultkeeper/wasm
```

**Requirements:** Node >= 24.7.0

## Quick start

This package is **ESM-only** — it ships an `import`-only `exports` map and no CommonJS
build, so there is no `require()` fallback. The snippet below is ESM and requires
`"type": "module"` in your `package.json` (or an ESM-capable loader/bundler). A default
`npm init -y` project is CommonJS, so add that field first — otherwise Node rejects the
`import` line with `SyntaxError: Cannot use import statement outside a module`:

In `package.json`:

```json
{
  "type": "module"
}
```

```ts
import { createVaultKeeper } from '@vaultkeeper/wasm'

const vault = await createVaultKeeper()

// Mint a JWE token directly from a value you already have — setup() does not
// read from the backend (see above), so no prior store() call is needed.
//
// setup() requires an explicit executable-trust choice: bind the calling
// executable's identity into the token, or deliberately skip that binding
// (development only). Omitting the choice throws ExecutableTrustRequiredError.
// With executablePath, setup() hashes that executable and records/checks it
// trust-on-first-use, throwing IdentityMismatchError if the hash changed from
// a previously approved value.
//
// IMPORTANT — do not point executablePath at a file you rebuild. Its content
// hash changes on every recompile/bundle, so `process.argv[1]` (your compiled
// entry file) throws IdentityMismatchError on the next run after any rebuild.
// For production, bind a STABLE anchor: `process.execPath` (the Node runtime)
// or the path to a released, unchanging binary. For local iterative dev, use
// `{ skipTrust: true }` (below) so a rebuild loop doesn't re-throw.
const jwe = await vault.setup('MY_API_KEY', 'my-secret-value', {
  executablePath: process.execPath, // production: a stable anchor (the Node runtime)
})
// …or, in development/tests only (no rebuild footgun):
// const jwe = await vault.setup('MY_API_KEY', 'my-secret-value', { skipTrust: true })

// Authorize: decrypt and validate. The result's `claims` never contain the
// raw secret — read it exactly once through the one-time accessor.
const result = await vault.authorize(jwe)
const apiKey = result.secret.read((value) => value)

// Rotate or revoke keys
vault.rotateKey()
vault.revokeKey()

// Clean up
vault.dispose()
```

This package ships a committed `.wasm` binary — no `wasm-pack` install step required to consume it.

The TypeScript SDK uses `HostCustody` for keeper-governed signing. A trusted
adapter supplies a `HostCustodyBackend.signing` implementation to enroll and
look up keys and to sign bytes using the authorized fingerprint and suite.
The keeper verifies the signature before it records release and returns the
detached JWS. A presence-required request also needs fresh evidence from the
same signing call.

## API methods

Await token operations, backend operations, and preflight checks. A runtime guard rejects an
un-awaited `setup()` promise passed to `authorize()`.

`retrieve()` and `secret.read()` require a writable, owner-only `keeper-audit-node.jsonl` in
the vault configuration directory, separate from the native CLI audit file. The Node sink
uses `/bin/chmod` to remove macOS ACLs; on Windows it relies on the vault directory's
protection, like the host's other private files. A host that cannot write a record
refuses to release the secret. Records are written synchronously, so they stay durable under
Node's permission model, which disables `fsync`. The
`dangerouslySkipAclCheck` key-publication option does not bypass audit protections.

`authorize()` checks published keys and admits the token. The synchronous accessor
checks expiry and the vault's observed key state again at release. Custom WASM bridges
must implement `recordAudit(line: string): true` and return `true` only after durable,
synchronous acceptance of the complete JSON line. A missing sink is a typed refusal.

| Method                                    | Kind      | What it does                                              |
| ----------------------------------------- | --------- | --------------------------------------------------------- |
| `createVaultKeeper(options?, configDir?)` | **async** | Load the WASM module and construct a vault instance       |
| `setup(secretName, secretValue, options)` | **async** | Mint a JWE token directly from `secretValue`              |
| `store(id, secret)`                       | **async** | Persist a secret through the `file` backend               |
| `retrieve(id)`                            | **async** | Read a stored secret from the `file` backend              |
| `delete(id)`                              | **async** | Remove a stored secret from the `file` backend            |
| `doctor()`                                | **async** | Run the preflight checks                                  |
| `authorize(jwe)`                          | **async** | Check token keys, decrypt, and expose the one-time secret |
| `config()`                                | sync      | Return the resolved vault configuration                   |
| `rotateKey()`                             | **async** | Rotate the encryption key                                 |
| `revokeKey()`                             | **async** | Emergency key revocation                                  |
| `dispose()`                               | sync      | Release the underlying WASM resources                     |

Custom `WasmHostPlatform` implementations supply `fileFingerprint(path)`. Resolve with
`{ dev, ino, size, mtimeNs }` as bigints, as returned by Node's `stat(path, { bigint: true })`,
or resolve with `undefined` when the target is absent. `createNodeHost()` already provides this method.

`setup()`'s `options` argument is **required** — it must carry exactly one executable-trust choice,
either `executablePath` (production) or `skipTrust: true` (development only). An options object with
neither (or both), and a 2-argument `setup(name, value)` call, are compile-time type errors — the
type system enforces the choice, with `ExecutableTrustRequiredError` as a runtime backstop for plain
JavaScript callers.

## Node permission model

With `skipDoctor: true`, file-backed operation requires read access to the SDK and read/write
access to the vault directory. On macOS, the SDK also needs `--allow-child-process`: every
`writeFile` (config, profiles, the trust manifest, secret entries and the file backend's key, not
only key files) runs `/bin/chmod -N` to clear inherited ACLs from its staging directory. With
filesystem-only grants on macOS, those writes fail with `FilesystemError`. Node's permission model
also disables `fsync`, so under `--permission` staged files are published without being flushed to
disk first. The same applies on filesystems that reject `fsync` (`EINVAL`, `ENOSYS`, `ENOTSUP`).

Keeper audit acknowledgement requires syncing the record and, on POSIX, opening and syncing its
directory. A directory that cannot be opened causes an `AuthorizationDeniedError`. Node's
permission model disables `fsync`, so directory-entry durability is not guaranteed under it;
Windows does not sync directories.

## Doctor / preflight checks

`vault.doctor()` runs the same preflight pass as the `vaultkeeper` library and CLI, returning a
`PreflightResult` whose per-dependency entries are classified **required** or **informational**
(see the [`vaultkeeper` README's "Doctor / preflight checks"](https://www.npmjs.com/package/vaultkeeper)
for the full model).

One WASM-specific caveat: this SDK persists secrets through the built-in **`file`** backend only —
it does not route through an OS-native credential store. But `doctor()` here runs the **unscoped**
preflight (it is not narrowed to the file backend the way `VaultKeeper.init()` narrows to your
configured backends), so the platform-native credential tool (`security` on macOS, `powershell` on
Windows, `secret-tool` on Linux) is still reported with `required: true`. For this SDK's file-backend
usage that entry is effectively an **inventory** signal, not a real readiness gate — a missing native
tool does not stop the SDK from working, because nothing here uses it. Only `openssl` (always
required) genuinely gates file-backend operation. Treat a failing native-tool entry from
`vault.doctor()` as informational unless you have separately arranged to use that OS store. (Scoping
the WASM `doctor()` to the file backend so this entry demotes to informational is tracked as a
follow-up; it needs a change to the Rust core and a rebuild of the committed `.wasm`.)

## Regenerating the committed artifact

This package ships a committed `.wasm` binary (`wasm/vaultkeeper_wasm_bg.wasm`) rather than
building from source at install time. Any change to `crates/vaultkeeper-wasm` or
`crates/vaultkeeper-core` that affects compiled behavior should regenerate and commit this artifact
in the same change — the committed binary is what every consumer of this package actually runs, so
it needs to reflect current source regardless of whether CI would catch a miss.

CI's `wasm-guards` job (`.github/workflows/ci.yml`) enforces part of that: it rebuilds with a
pinned toolchain on every push/PR and fails if the rebuild's **export/import surface** doesn't
match what's committed. Its guarantee is scoped to that surface, not full behavioral equivalence —
see the header comment in `scripts/wasm-export-fingerprint.mjs` for exactly what it does and
doesn't catch (in short: it catches "the exported/imported contract changed without a
regeneration," not "the source changed in a way that kept the same contract" — the latter is
covered by this package's own test suite, not by this check).

The check is a functional fingerprint, not a raw byte hash: a pinned toolchain does **not** produce
byte-identical `.wasm` output across different host platforms (confirmed — a Linux CI rebuild and a
macOS rebuild of the identical commit differ in internal type-table layout, data-segment ordering,
and wasm-bindgen's per-build closure-shim symbol hashes, none of which is an actual behavior
change). So your local rebuild does not need to byte-match CI's — only the set of exports/imports
needs to match, which it will as long as you haven't changed the crate's public surface without
regenerating.

The exact toolchain versions (Rust, `wasm-pack`, `wasm-opt`/binaryen) and the size budget are pinned
in [`crates/vaultkeeper-wasm/wasm-toolchain.env`](../../crates/vaultkeeper-wasm/wasm-toolchain.env) —
the single source of truth CI reads from. Use the same versions locally or the drift check will
fail on your PR even though your rebuild "looks right."

```sh
# 1. Read the pinned versions
cat crates/vaultkeeper-wasm/wasm-toolchain.env

# 2. Install that exact Rust toolchain (adds the wasm32 target too)
rustup toolchain install <RUST_TOOLCHAIN_VERSION> --target wasm32-unknown-unknown
rustup default <RUST_TOOLCHAIN_VERSION>   # or use `+<version>` per-command below

# 3. Install that exact wasm-pack version
cargo install wasm-pack --version <WASM_PACK_VERSION> --locked

# 4. Install that exact wasm-opt (binaryen) version and put it FIRST on PATH —
#    wasm-pack uses whatever wasm-opt it finds on PATH, so a different
#    system-installed version (e.g. from Homebrew) will silently produce a
#    different, non-matching binary.
#    macOS: https://github.com/WebAssembly/binaryen/releases/download/version_<BINARYEN_VERSION>/binaryen-version_<BINARYEN_VERSION>-arm64-macos.tar.gz
#    Linux: .../binaryen-version_<BINARYEN_VERSION>-x86_64-linux.tar.gz
#    Extract it, then:
export PATH="/path/to/binaryen-version_<BINARYEN_VERSION>/bin:$PATH"

# 5. Rebuild with CARGO_HOME normalized out of embedded debug paths — reduces
#    (but does not eliminate — see above) incidental differences from CI's
#    rebuild. Not required for the drift check to pass, but keeps diffs small.
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo-home"
wasm-pack build --target nodejs crates/vaultkeeper-wasm --out-dir /tmp/vaultkeeper-wasm-rebuild

# 6. Copy the rebuilt artifacts over the committed ones and commit
cp /tmp/vaultkeeper-wasm-rebuild/vaultkeeper_wasm_bg.wasm* packages/vaultkeeper-wasm/wasm/
cp /tmp/vaultkeeper-wasm-rebuild/vaultkeeper_wasm.{js,d.ts} packages/vaultkeeper-wasm/wasm/

# 7. Optional: verify the export/import surface matches what's currently
#    committed before you overwrite it (useful before step 6, to see if a
#    regeneration is even needed):
node scripts/wasm-export-fingerprint.mjs \
  packages/vaultkeeper-wasm/wasm/vaultkeeper_wasm_bg.wasm \
  /tmp/vaultkeeper-wasm-rebuild/vaultkeeper_wasm_bg.wasm
```

`wasm-opt -Oz` (aggressive size optimization) runs automatically as part of step 5 via
`[package.metadata.wasm-pack.profile.release]` in `crates/vaultkeeper-wasm/Cargo.toml` — no
separate post-processing step is needed.

## Full documentation

See the [repository README](https://github.com/mike-north/vaultkeeper#readme) for the delegated
access patterns (fetch/exec) available in the pure TypeScript `vaultkeeper` library, which are
recommended over this package's lower-level `store()`/`retrieve()` APIs when avoiding raw secret
exposure in application memory matters.

## License

MIT
