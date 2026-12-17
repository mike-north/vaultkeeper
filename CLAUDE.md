# vaultkeeper — Agent Instructions

## Project overview

vaultkeeper is a polyglot monorepo (TypeScript + Rust) providing unified, policy-enforced secret storage across OS credential backends. It uses pnpm workspaces for TypeScript packages and a Cargo workspace for Rust crates, with Nx orchestrating dependency-graph-aware builds across both.

### TypeScript packages (`packages/`)

- **`vaultkeeper`** (`packages/vaultkeeper/`) — TypeScript library: ESM-first with dual CJS/ESM output. The public API is type-checked and validated by API Extractor.
- **`@vaultkeeper/cli`** (`packages/cli/`) — TypeScript CLI: `npx vaultkeeper` with lazy-loaded subcommands.
- **`@vaultkeeper/wasm`** (`packages/vaultkeeper-wasm/`) — WASM-backed SDK for Node.js. Wraps the Rust core compiled to WebAssembly with a Node.js host platform bridge.
- **`@vaultkeeper/test-helpers`** (`packages/test-helpers/`) — Test utilities: InMemoryBackend and TestVault for fast, hermetic tests.
- **`@vaultkeeper/cli-test-helpers`** (`packages/cli-test-helpers/`) — CLI test harness: creates isolated temp config dirs for subprocess testing.
- **`@vaultkeeper/cli-tests`** (`packages/cli-tests/`) — CLI user acceptance tests and conformance tests against the Rust binary.

### Rust crates (`crates/`)

- **`vaultkeeper-core`** — Core library: all business logic, crypto (JWE, AES-256-GCM), backends, key management, identity, doctor checks. Platform-agnostic via `HostPlatform` trait.
- **`vaultkeeper-cli`** — Native CLI binary using clap. Provides `NativeHostPlatform` impl.
- **`vaultkeeper-wasm`** — wasm-bindgen wrapper over core. Compiled with `wasm-pack --target nodejs`.
- **`vaultkeeper-conformance`** — Data-driven conformance test definitions. Exports cases as JSON for both Rust and JS test runners.
- **`vaultkeeper-stub-tools`** — Dev-only, table-driven paired-double/stub-tool framework. Ships five `vk-stub-*` binaries (`vk-stub-ykman`, `vk-stub-secret-tool`, `vk-stub-security`, `vk-stub-op`, `vk-stub-powershell`) that reproduce the argv/stdin/stdout/stderr/exit contract of the real subprocess-driven backends; never a runtime dependency.

## Package manager

Always use `pnpm`. Never use `npm` or `npx`.

- Run scripts: `pnpm <script>`
- Execute binaries: `pnpm exec <binary>` (e.g. `pnpm exec tsc`)
- One-off packages: `pnpm dlx <package>` (not `npx`)
- TypeScript compiler: `pnpm exec tsc` — never `npx tsc` or `pnpm dlx tsc`

## Workspace structure

```
vaultkeeper/
├── Cargo.toml              (Cargo workspace root)
├── pnpm-workspace.yaml     (pnpm workspace root)
├── package.json            (private workspace root — Nx scripts)
├── nx.json                 (Nx orchestration config)
├── tsconfig.base.json      (shared TS compiler options)
├── eslint.config.ts        (shared lint config)
├── vitest.workspace.ts     (vitest workspace config)
├── crates/
│   ├── vaultkeeper-core/       (Rust core library)
│   ├── vaultkeeper-cli/        (Rust native CLI)
│   ├── vaultkeeper-wasm/       (Rust WASM bindings)
│   ├── vaultkeeper-conformance/ (conformance test data)
│   └── vaultkeeper-stub-tools/  (dev-only paired-double/stub-tool framework)
├── packages/
│   ├── vaultkeeper/            (TS library)
│   ├── cli/                    (TS CLI)
│   ├── vaultkeeper-wasm/       (WASM SDK — TS wrapper + committed .wasm)
│   ├── test-helpers/           (test utilities)
│   ├── cli-test-helpers/       (CLI test harness)
│   └── cli-tests/              (CLI UATs + conformance runner)
```

## Build orchestration (Nx)

All workspace-level scripts use Nx for dependency-graph-aware execution with caching. Nx understands inter-package dependencies and runs tasks in correct order.

**Never invoke `nx` directly** — use the npm scripts in root `package.json`.

### Workspace-level scripts

| Script                     | Purpose                                                                      |
| -------------------------- | ---------------------------------------------------------------------------- |
| `pnpm build`               | Build all TS packages (Nx resolves dependency order)                         |
| `pnpm clean`               | Clean all packages                                                           |
| `pnpm test`                | Run all tests across all packages                                            |
| `pnpm test:watch`          | Run tests in watch mode (vitest workspace)                                   |
| `pnpm check`               | Run typecheck + lint + API report validation + dependency direction          |
| `pnpm check:typecheck`     | `tsc --noEmit` in all packages                                               |
| `pnpm check:lint-ts`       | `eslint .` in all packages                                                   |
| `pnpm check:api-report`    | Validate API reports                                                         |
| `pnpm check:syncpack`      | Enforce dependency direction between workspace packages (`.syncpackrc.json`) |
| `pnpm generate:api-report` | Update API reports                                                           |
| `pnpm check:api-docs`      | Validate `docs/api/` is not stale (CI-enforced)                              |
| `pnpm generate:api-docs`   | Regenerate `docs/api/` markdown                                              |
| `pnpm check:rust-api`      | Validate `crates/vaultkeeper-core/public-api.txt` is not stale (CI-enforced) |
| `pnpm generate:rust-api`   | Regenerate `crates/vaultkeeper-core/public-api.txt`                          |

### Rust builds

Rust builds are separate from Nx (Cargo manages its own dependency graph):

| Command                                                   | Purpose                        |
| --------------------------------------------------------- | ------------------------------ |
| `cargo build`                                             | Build all Rust crates          |
| `cargo test`                                              | Run all Rust tests (130 tests) |
| `cargo clippy`                                            | Lint Rust code                 |
| `wasm-pack build --target nodejs crates/vaultkeeper-wasm` | Build WASM module              |

The WASM output (`packages/vaultkeeper-wasm/wasm/`) is committed to git so TypeScript builds work without wasm-pack installed.

### Package-level (run with `--filter`)

Use `pnpm --filter <name>` to target a specific package:

- `pnpm --filter vaultkeeper build`
- `pnpm --filter @vaultkeeper/wasm test`

Run `pnpm check` before declaring any implementation task complete.

When the public API surface changes, run `pnpm generate:api-report` and commit the updated `api-report/` files.

## Source layout (packages/vaultkeeper)

```
src/
  index.ts           # Public re-exports — all public API must flow through here
  vault.ts           # VaultKeeper class — main entry point
  types.ts           # Shared interfaces and type aliases
  errors.ts          # Error hierarchy (all extend VaultError)
  config.ts          # Config loading and validation
  backend/           # SecretBackend implementations and registry
  jwe/               # JWE token creation, decryption, and blocklist
  keys/              # KeyManager and key rotation logic
  doctor/            # Preflight checks (runDoctor and per-dependency checks)
  identity/          # Executable trust verification, TOFU manifest, CapabilityToken
  access/            # delegatedFetch, delegatedExec, createSecretAccessor
  util/              # Platform detection and shared utilities
```

## Source layout (crates/vaultkeeper-core)

```
src/
  lib.rs             # Crate root — re-exports public API
  vault.rs           # VaultKeeper orchestrator
  types.rs           # Shared types (VaultConfig, DevelopmentMode, etc.)
  errors.rs          # Error hierarchy (VaultError via thiserror)
  config/            # Config loading and validation
  backend/           # SecretBackend trait, FileBackend, InMemoryBackend, registry
  jwe/               # JWE token create/decrypt (AES-256-GCM, compatible with jose)
  keys/              # KeyManager, rotation, grace periods
  identity/          # SHA-256 hashing, TOFU manifest, trust tiers
  doctor/            # Preflight check types and logic
  access/            # SecretAccessor re-export; higher-level patterns live in TS SDK
  util/              # Time utilities
```

## Test layout

### TypeScript tests

```
packages/vaultkeeper/test/
  unit/              # Pure unit tests, dependencies mocked
  integration/       # Real component boundaries wired together
  e2e/               # Full assembled flow tests

packages/cli-tests/test/
  e2e/               # CLI user acceptance tests (subprocess)
  conformance/       # Data-driven tests against the Rust CLI binary
```

Tests use vitest (except `@vaultkeeper/wasm` which uses `node:test`). Coverage collected with `v8`.

### Type-level tests

For "this must not typecheck" assertions (verifying a type constraint is enforced at compile time,
not just at runtime), the canonical convention for any package that uses vitest is **vitest's
built-in typecheck mode**:

- A `test/types/<name>.test-d.ts` file, using `describe`/`it` from vitest with `expectTypeOf` for
  structural assertions and `@ts-expect-error` immediately above the line that must fail to
  compile. See `packages/vaultkeeper/test/types/setup-options.test-d.ts` for the reference example.
- Gated by a package-local `tsconfig.test-d.json` (narrowly scoped to `src` plus `test/types`, not
  the whole `test` tree), wired into the package's `vitest.config.ts` via:
  ```ts
  test: {
    typecheck: {
      enabled: true,
      tsconfig: './tsconfig.test-d.json',
      include: ['test/**/*.test-d.ts'],
    },
  }
  ```
  This runs automatically as part of the package's ordinary `vitest run` (`pnpm test`) and CI — no
  separate script or nx target is needed.
- Do not add `tsd` as a dependency anywhere in this repo. Vitest's `expectTypeOf`/`@ts-expect-error`
  already cover the same ground `tsd`'s `expectType`/`expectError` would, and a package here already
  uses vitest for runtime tests — introducing a second type-only test runner would recreate the
  inconsistency this convention exists to resolve (see issue #199).
- Prefer this over a bare `tsc --noEmit -p tsconfig.test.json` script: both catch a stale
  `@ts-expect-error` (TS2578 fires either way), but vitest's typecheck mode runs as part of the
  package's normal `vitest run`/CI invocation — no separate script or nx target to add, wire into
  `check`, and keep in sync — and reports type-level results alongside the runtime tests in one
  `describe`/`it`/`expectTypeOf` structure instead of a second, differently-shaped fixture file.

**Exception — `@vaultkeeper/wasm`:** this package deliberately uses `node:test`, not vitest, for
runtime tests, so it cannot host vitest's typecheck mode. Its type-only `*.test-d.ts` fixtures
instead live under `src/test/` (e.g. `packages/vaultkeeper-wasm/src/test/setup-options.test-d.ts`)
and are gated by the package's ordinary `check:typecheck` (`tsc --noEmit`), since `src/test` already
falls under the package's main `tsconfig.json` include. This is the one place in the repo where the
plain-`tsc`-only style is intentional rather than a convention to migrate away from.

### Rust tests

- `crates/vaultkeeper-core/tests/` — unit tests (47 tests)
- `crates/vaultkeeper-cli/tests/` — CLI integration tests (8 tests)
- `crates/vaultkeeper-conformance/tests/` — conformance runner (19 cases)

### Conformance testing

Both CLIs (Rust native and TS) are tested against the same data-driven test cases:

1. Cases defined in `crates/vaultkeeper-conformance/src/lib.rs`
2. Exported as JSON via `cargo run -p export-conformance`
3. JS runner in `packages/cli-tests/test/conformance/` loads `cases.json` and tests the Rust binary
4. Rust runner in `crates/vaultkeeper-conformance/tests/` tests the same binary directly
5. TS CLI tested via `packages/cli-tests/test/e2e/` (subprocess tests against `@vaultkeeper/cli`)

The JS conformance runner skips gracefully (`describe.skipIf`) when the Rust binary isn't available.

## TypeScript configuration

Shared compiler options live in `tsconfig.base.json` at the root. Each package extends it.

- `target`: ES2022
- `module` / `moduleResolution`: NodeNext
- `strict`: true — all strictness flags enabled
- `noUncheckedIndexedAccess`: true — array/index access returns `T | undefined`
- `exactOptionalPropertyTypes`: true — do not assign `undefined` to optional properties
- `verbatimModuleSyntax`: true — use `import type` for type-only imports
- `esModuleInterop`: false — do not add synthetic default imports
- `allowSyntheticDefaultImports`: false — do not allow synthetic defaults
- `noEmitOnError`: true — build fails on type errors

Do not add `skipLibCheck: true` without explicit approval. Do not enable `esModuleInterop` or `allowSyntheticDefaultImports`.

## ESLint configuration

ESLint uses `typescript-eslint` with `strictTypeChecked` + `stylisticTypeChecked`. Formatting is handled by Prettier, not ESLint (`eslint-config-prettier` is applied last). The config lives at the workspace root and applies to all packages.

Additional plugins active: `eslint-plugin-n` (Node.js built-in usage) and `eslint-plugin-security`.

Key rules to respect:

- `@typescript-eslint/consistent-type-assertions: { assertionStyle: 'never' }` — **no `as` casts anywhere**. If you need to assert a type, redesign the code so the type flows correctly.
- `@typescript-eslint/no-explicit-any: error` — no `any`.
- All `no-unsafe-*` rules are errors — do not suppress them without a documented reason.
- `@typescript-eslint/no-unused-vars` — underscore-prefix (`_name`) to intentionally ignore.
- `no-plusplus: off` — `++` and `--` are allowed.

When ESLint reports an error, fix the code — do not add `// eslint-disable` comments unless there is no other option, and document the reason when you do.

Generated files in `**/wasm/**` (wasm-pack output) are excluded from linting.

## API Extractor

API Extractor v7 (`@microsoft/api-extractor`) is configured per-package in `api-extractor.json`. Each package generates its own `.d.ts` rollup and API report.

Workflow:

1. `pnpm build` — produces `dist/*.d.ts` source files
2. `pnpm generate:api-report` — updates API reports in all packages
3. Commit `api-report/` when the public API changes
4. `pnpm check:api-report` (no `--local`) validates the committed report matches the built output; this runs in CI

Every exported symbol in a package's `src/index.ts` must have a `@public` or `@packageDocumentation` JSDoc tag (or be marked `@internal` / `@alpha` / `@beta` if not yet stable).

This is enforced twice. API Extractor treats `ae-missing-release-tag` and `ae-internal-missing-underscore` as errors in every package's `api-extractor.json`. ESLint (`@api-extractor-tools/eslint-plugin`) requires a release tag on every `export` under `packages/*/src/`, so a module-level export that is not re-exported from `src/index.ts` carries `@internal`. The TSDoc block must be the last comment before the declaration: a `//` comment between the two hides the tag from the lint rule.

API Extractor writes its release-tag declaration rollups under each package's `tmp/api-extractor/rollups/` directory. Published declarations come from the build's `dist/` output. The dual ESM/CJS packages (`vaultkeeper`, `@vaultkeeper/test-helpers`, `@vaultkeeper/cli-test-helpers`) resolve types through the conditional `exports` map (`import.types` / `require.types`), which points at the per-format `tsup` declarations. The packed-install and pack-contents tests in `packages/cli-tests/test/packaging/` verify these entry points.

### Generated API docs (`docs/api/`)

`docs/api/*.md` is `@microsoft/api-documenter` output rendered from the API Extractor `.api.json` doc model (`vaultkeeper`, `@vaultkeeper/test-helpers`, `@vaultkeeper/wasm`). It is generated, not hand-edited — treat any public API/JSDoc change as also touching `docs/api/`.

Workflow:

1. Change a public API signature or its JSDoc (an exported symbol in `src/index.ts`, its parameters, or its doc comments).
2. Run `pnpm build && pnpm generate:api-docs` — this rebuilds, regenerates `api-report/`, and rewrites `docs/api/` from the fresh doc model.
3. Commit the changed/added/removed files under `docs/api/`.
4. `pnpm check:api-docs` regenerates into a temp directory and diffs it against the committed `docs/api/`; it fails (and CI fails) if they differ — this catches both a stale regen and a hand-edited or prettier-mangled `docs/api/` file. It is **not** self-contained: it consumes the API Extractor doc-model JSON (`tmp/api-extractor/*.api.json`) that `pnpm build && pnpm check:api-report` (or `generate:api-report`) already produced — run one of those first, exactly as CI does (`check:api-report` immediately before `check:api-docs`).

`docs/api/` is marked `linguist-generated=true` in `.gitattributes` and listed in `.prettierignore` — **never run Prettier over it**. `@microsoft/api-documenter`'s Markdown output is sensitive to exact blank-line placement (its own renderer, not Prettier's), and Prettier collapses/reflows that structure, corrupting the file. If `docs/api/` needs reformatting, that only ever happens by re-running `pnpm generate:api-docs`, never by hand or via Prettier.

### Rust public-API snapshot (`crates/vaultkeeper-core/public-api.txt`)

`api-report/*.api.md` (API Extractor) covers only the TypeScript packages. `crates/vaultkeeper-core/public-api.txt` is the equivalent committed, diffable listing for `vaultkeeper-core`'s public surface — generated by [`cargo public-api`](https://github.com/cargo-public-api/cargo-public-api), CI-enforced the same way as `check:api-report` (docs/specs/001 §3.1).

Scope: **`vaultkeeper-core` only**. `vaultkeeper-cli` is a binary with no library surface to snapshot. `@vaultkeeper/wasm`'s exported bindings are already covered by two other checks — do not add a fourth: `scripts/wasm-export-fingerprint.mjs` (wired into the `wasm-guards` CI job) asserts the _set_ of wasm exports/imports, and `@vaultkeeper/wasm`'s own `api-report/` covers the _TS_ shape of the wrapper. This Rust listing covers only the native `vaultkeeper-core` crate's public items.

`cargo public-api` builds rustdoc JSON, which requires nightly rustdoc flags — the exact nightly toolchain and `cargo-public-api` version are pinned in `crates/vaultkeeper-core/rust-api-toolchain.env` (same pinning pattern as `crates/vaultkeeper-wasm/wasm-toolchain.env`; a floating nightly would make the gate flaky).

Workflow:

1. Change `vaultkeeper-core`'s public surface (an added/removed/renamed `pub` item, trait, or trait impl anywhere reachable from `lib.rs`'s `pub use`/`pub mod` tree).
2. Install the pinned toolchain once: `rustup toolchain install <RUST_API_NIGHTLY_TOOLCHAIN>` and `cargo install cargo-public-api --version <CARGO_PUBLIC_API_VERSION> --locked` (read the exact versions from `crates/vaultkeeper-core/rust-api-toolchain.env`).
3. Run `pnpm generate:rust-api` to regenerate `crates/vaultkeeper-core/public-api.txt`, and commit it.
4. `pnpm check:rust-api` regenerates into a temp file and diffs it against the committed listing, failing on any drift; this runs as the `rust-public-api` CI job on every push/PR.

**Governance (docs/specs/001 §3.5, normative):** a diff that touches `crates/vaultkeeper-core/public-api.txt` (or `api-report/*.api.md`, or a CLI help snapshot) is _by definition_ a surface change. It requires the corresponding spec section updated in the **same PR** — Part 2 of docs/specs/001 for a library change — and carries explicit owner-level review scrutiny. The mechanical diff proves the surface changed; the spec diff proves the change was designed, not incidental.

## Conventions

### Releases are human-gated

Merging the changesets bot PR — branch `changeset-release/main`, titled
"Version Packages" — **is** the release trigger: it runs the release workflow, publishing
to npm (OIDC trusted publishing) and crates.io. No agent may merge that PR,
enable auto-merge on it, or otherwise cause it to merge — regardless of CI or
review-thread state. Only a human merges it. If its state blocks other work,
report that to the user and stop.

### Changesets and versions

Every PR that changes published code (a published package's `src/` or `package.json`, `packages/vaultkeeper-wasm/wasm/` or `host/`, the root `Cargo.toml`/`Cargo.lock`, or `vaultkeeper-core`/`vaultkeeper-cli`/`vaultkeeper-wasm` sources or `Cargo.toml`) must add or edit a changeset (`pnpm exec changeset`). A Rust change's changeset must bump `@vaultkeeper/wasm`. The `Changeset Check` CI job (`scripts/check-changeset.sh`) enforces this; add the `no-changeset` label to a PR that should not be released.

The Cargo workspace version is not a separate decision: `scripts/version.sh` copies `@vaultkeeper/wasm`'s new version into `Cargo.toml` when the Version Packages PR is built, because the WASM SDK wraps the Rust core. So a Rust-only change ships by adding a `@vaultkeeper/wasm` changeset that describes it.

### Errors

All errors extend `VaultError` (defined in `packages/vaultkeeper/src/errors.ts`). When adding a new error class:

- Extend the closest existing base (e.g. `VaultError` directly if no better parent exists)
- Set `this.name` in the constructor to match the class name
- Add strongly-typed extra fields for machine-readable context
- Export from `src/index.ts`

Never throw plain `Error` objects — always use a typed subclass from the error hierarchy.

### Backends

All backends implement `SecretBackend` from `packages/vaultkeeper/src/backend/types.ts`. Register new backends with `BackendRegistry.register(type, factory)`. The factory is a `BackendFactory` — it receives the backend's own `BackendConfig` (forwarded by `BackendRegistry.create(type, config)`) and returns a `SecretBackend` instance. A factory that needs no configuration may ignore the argument. File-based backends should honor `BackendConfig.path` as their storage directory (see `FileBackend`, `DpapiBackend`, `YubikeyBackend`).

Plugin backends (1Password, YubiKey) are flagged with `plugin: true` in `BackendConfig`.

### JWE tokens

Tokens are compact JWE strings. The TS library uses the `jose` npm package; the Rust core uses `aes-gcm` + `base64ct` directly (wire-compatible). The encrypted payload is `VaultClaims`. Keys are managed by `KeyManager`. Do not roll a custom encryption scheme — use the existing token APIs.

### Rust/TS interop

- Config JSON uses **camelCase** field names, enforced via `#[serde(rename_all = "camelCase")]`
- `TrustTier` has two wire forms depending on where it appears. New JWE `tid` claims use exact strings (`"1"`, `"2"`, `"3"`); both runtimes also accept the bare numbers emitted by older TypeScript versions. Other values are rejected. In `config.json`'s `defaults.trustTier` it is a **bare number** (`3`) — matching the CLI `config init` output, the TS library, and the README. The config reader (both Rust core and TS) accepts either form for backward compatibility (issue #200).
- Older TypeScript readers only accept numeric `tid`: upgrade readers before issuing new string-tier tokens, or coordinate the upgrade across runtimes.
- VaultClaims fields use serde renames: `use_limit` → JSON `use`, `reference` → JSON `ref`
- Both CLIs have identical command surfaces and output formats for shared commands, with documented divergences governed by `docs/specs/001-surface-governance.md` (e.g. B9: `run`'s `exec`/`--profile`/`--set`/`--dry-run` fold-in is native-CLI-only for now)

### Access patterns

- Delegated fetch/exec: substitute `{{secret}}` placeholders; the raw secret must never appear in a return value. Exception: delegated fetch streams the server-controlled response body unredacted, so a server can echo the secret there; its headers and reason phrase are redacted best-effort and its `url` shows placeholders as `[REDACTED]`.
- Controlled direct: use `createSecretAccessor` — wraps the secret in an auto-zeroing `Buffer` accessible only through a one-time `read()` callback

### Security rules

- Never pass secrets as CLI arguments — use stdin or environment variables
- Use AES-256-GCM for any symmetric encryption — never AES-CBC
- Zero `Buffer` instances containing secrets after use
- Treat `VaultClaims.val` as the only location where the raw secret travels in memory; keep that path short

## Dependency notes

The runtime dependencies of `vaultkeeper` (TS) are `jose` for JWE/JWT and `@vaultkeeper/wasm` for file store migration. The `@vaultkeeper/wasm` package has no runtime npm dependencies — it ships a committed `.wasm` binary. The `@vaultkeeper/test-helpers` package depends on `vaultkeeper` via `workspace:*`. Do not add runtime dependencies without discussion.
