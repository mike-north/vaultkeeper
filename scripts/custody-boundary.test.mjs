// Store format is the only workspace layer below custody.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

test('keeper owns the governed custody edge above the workspace store format leaf', () => {
  const metadata = JSON.parse(
    execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps'], { encoding: 'utf8' }),
  )
  const workspace = new Set(metadata.workspace_members)
  const packages = metadata.packages.filter((pkg) => workspace.has(pkg.id))
  const custody = packages.find((pkg) => pkg.name === 'vaultkeeper-custody')
  const core = packages.find((pkg) => pkg.name === 'vaultkeeper-core')
  const keeper = packages.find((pkg) => pkg.name === 'vaultkeeper-keeper')
  const format = packages.find((pkg) => pkg.name === 'vaultkeeper-store-format')
  assert.ok(custody, 'custody must be a workspace crate')
  assert.ok(core, 'core must remain a workspace crate')
  assert.ok(keeper, 'keeper must be a workspace crate')
  assert.ok(format, 'store format must be a workspace crate')
  const names = new Set(packages.map((pkg) => pkg.name))
  assert.deepEqual(
    keeper.dependencies.filter((dep) => names.has(dep.name)).map((dep) => dep.name),
    ['vaultkeeper-custody'],
  )
  assert.deepEqual(
    custody.dependencies
      .filter((dep) => dep.kind !== 'dev' && names.has(dep.name))
      .map((dep) => dep.name),
    ['vaultkeeper-store-format'],
  )
  assert.deepEqual(
    format.dependencies.filter((dep) => names.has(dep.name)),
    [],
  )
  assert.ok(
    core.dependencies.some((dep) => dep.name === 'vaultkeeper-custody' && dep.kind === null),
  )
  assert.ok(core.dependencies.some((dep) => dep.name === 'vaultkeeper-keeper' && dep.kind === null))
})

test('keeper source does not use a SHA-256 hasher', () => {
  function checkDirectory(directory) {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name)
      if (entry.isDirectory()) checkDirectory(path)
      else if (entry.name.endsWith('.rs')) {
        assert.doesNotMatch(readFileSync(path, 'utf8'), /sha[_-]?256/i, path)
      }
    }
  }
  checkDirectory('crates/vaultkeeper-keeper/src')
})

test('native and WASM entry points dispatch administrative custody through the keeper', () => {
  const native = readFileSync('crates/vaultkeeper-cli/src/main.rs', 'utf8')
  const wasm = readFileSync('crates/vaultkeeper-wasm/src/wasm_impl.rs', 'utf8')
  // Bridge diagnostics exercise raw adapter contracts without exporting an SDK
  // method. Limit the exception to the specific existing diagnostic functions.
  const publicBindings = wasm.replace(
    /^pub async fn __test_(?:js_secret_backend_(?:is_available|store|retrieve|delete|exists|list)|yubikey_list)\b[\s\S]*?^}/gm,
    '',
  )
  for (const source of [native.replace('config_path.exists()', ''), publicBindings]) {
    assert.doesNotMatch(
      source,
      /\.\s*(?:store|delete|exists|list|is_available|signing_suites|get_public_key|generate_signing_key)(?:_with_outcome)?\s*\(/,
    )
    assert.doesNotMatch(
      source,
      /\b(?:get_backend_capabilities|initialize_key_state|mutate_key_state|mutate_revocation_state|save_key_state)\b|VaultKeeper\s*::\s*init\s*\(/,
    )
    assert.match(source, /VaultKeeper::init_governed\(/)
  }
})
