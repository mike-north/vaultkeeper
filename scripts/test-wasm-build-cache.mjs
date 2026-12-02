import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

test('a test-only edit rebuilds the compiled WASM SDK tests with a warm cache', () => {
  const source = process.cwd()
  const scratch = join(source, 'scratch')
  mkdirSync(scratch, { recursive: true })
  const workspace = mkdtempSync(join(scratch, 'wasm-build-cache-'))
  try {
    const packageRoot = 'packages/vaultkeeper-wasm'
    mkdirSync(join(workspace, packageRoot), { recursive: true })
    for (const path of [
      '.gitignore',
      'eslint.config.ts',
      'nx.json',
      'package.json',
      'pnpm-lock.yaml',
      'pnpm-workspace.yaml',
      'tsconfig.base.json',
    ]) {
      cpSync(join(source, path), join(workspace, path))
    }
    cpSync(join(source, packageRoot), join(workspace, packageRoot), {
      recursive: true,
      filter: (path) =>
        !['node_modules', 'dist', 'tmp'].some((dir) => path === join(source, packageRoot, dir)),
    })
    const fixture = 'crates/vaultkeeper-core/tests/fixtures/ts-written-keystate'
    mkdirSync(join(workspace, fixture), { recursive: true })
    cpSync(join(source, fixture), join(workspace, fixture), { recursive: true })
    for (const root of ['', packageRoot]) {
      symlinkSync(
        join(source, root, 'node_modules'),
        join(workspace, root, 'node_modules'),
        'junction',
      )
    }

    const env = {
      ...process.env,
      NX_CACHE_DIRECTORY: join(workspace, '.nx/cache'),
      NX_DAEMON: 'false',
      NX_NO_CLOUD: 'true',
      FORCE_COLOR: '0',
    }
    // The SDK's own Node test runner needs to start a separate test run.
    delete env.NODE_TEST_CONTEXT
    delete env.NO_COLOR
    const run = (script) => {
      const result = spawnSync('pnpm', [script, '--projects=@vaultkeeper/wasm'], {
        cwd: workspace,
        encoding: 'utf8',
        env,
      })
      assert.ifError(result.error)
      return { status: result.status, output: result.stdout + result.stderr }
    }

    // A failing assertion distinguishes execution of the edited test from a stale cache hit.
    const probe = join(workspace, packageRoot, 'src/test/build-cache.test.ts')
    const passing = `import * as assert from 'node:assert/strict'
import { test } from 'node:test'

test('compiled cache probe', () => {
  assert.equal(1, 1, 'edited WASM assertion reached')
})
`
    writeFileSync(probe, passing)
    const build = run('build')
    assert.equal(build.status, 0, build.output)
    const warm = run('test')
    assert.equal(warm.status, 0, warm.output)
    assert.match(warm.output, /nx run @vaultkeeper\/wasm:build +\[local cache\]/)
    assert.match(warm.output, /compiled cache probe/)

    writeFileSync(probe, passing.replace('assert.equal(1, 1,', 'assert.equal(1, 2,'))
    const edited = run('test')
    assert.equal(edited.status, 1, `Expected the edited assertion to fail:\n${edited.output}`)
    assert.match(edited.output, /edited WASM assertion reached/)
    assert.match(
      readFileSync(join(workspace, packageRoot, 'dist/test/build-cache.test.js'), 'utf8'),
      /assert\.equal\(1, 2,/,
    )
  } finally {
    rmSync(workspace, { recursive: true, force: true })
  }
})
