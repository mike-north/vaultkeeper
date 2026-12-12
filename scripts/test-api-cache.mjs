/** Verifies that API extraction has its own cache outputs and preserves the packaged build. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { test } from 'node:test'

const packages = ['vaultkeeper', 'test-helpers', 'vaultkeeper-wasm', 'cli', 'cli-test-helpers']
const projects = [
  'vaultkeeper',
  '@vaultkeeper/test-helpers',
  '@vaultkeeper/wasm',
  '@vaultkeeper/cli',
  '@vaultkeeper/cli-test-helpers',
]

test('cached API extraction restores its artifacts and preserves packaged build output', () => {
  const source = process.cwd()
  const scratch = mkdtempSync(join(tmpdir(), 'vaultkeeper-api-cache-'))
  const workspace = join(scratch, 'workspace')
  try {
    // Isolate all generated files and preserve the installed dependencies for the subprocesses.
    const include = (path) =>
      !['.git', '.nx', 'node_modules', 'target', 'dist', 'tmp', 'scratch'].includes(basename(path))
    mkdirSync(workspace)
    for (const entry of readdirSync(source).filter(include)) {
      cpSync(join(source, entry), join(workspace, entry), { recursive: true, filter: include })
    }
    for (const root of [
      '',
      ...packages.map((pkg) => join('packages', pkg)),
      join('packages', 'cli-tests'),
    ]) {
      const modules = join(source, root, 'node_modules')
      if (existsSync(modules)) {
        cpSync(modules, join(workspace, root, 'node_modules'), {
          recursive: true,
          verbatimSymlinks: true,
          filter: (path) => path !== join(source, 'node_modules', '.pnpm'),
        })
      }
    }
    symlinkSync(
      join(source, 'node_modules', '.pnpm'),
      join(workspace, 'node_modules', '.pnpm'),
      'dir',
    )
    const env = {
      ...process.env,
      CI: 'true',
      NX_CACHE_DIRECTORY: join(scratch, 'cache'),
      NX_DAEMON: 'false',
      NX_TUI: 'false',
      FORCE_COLOR: '0',
    }
    const run = (script) =>
      execFileSync('pnpm', [script], {
        cwd: workspace,
        encoding: 'utf8',
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    const dist = (pkg) => join(workspace, 'packages', pkg, 'dist')
    // Package tarballs include dist, so its full file set and contents matter.
    const buildFiles = () =>
      packages.flatMap((pkg) =>
        readdirSync(dist(pkg), { recursive: true, withFileTypes: true })
          .filter((entry) => entry.isFile())
          .map((entry) => join(entry.parentPath, entry.name))
          .sort(),
      )
    const model = (pkg) =>
      join(
        workspace,
        'packages',
        pkg,
        'tmp/api-extractor',
        `${pkg === 'vaultkeeper-wasm' ? 'wasm' : pkg}.api.json`,
      )
    // The four rollups expose different release-tag views of each package's API.
    const rollups = (pkg) =>
      ['unstripped', 'beta', 'alpha', 'public'].map((view) =>
        join(
          workspace,
          'packages',
          pkg,
          'tmp/api-extractor/rollups',
          `${pkg === 'vaultkeeper-wasm' ? 'wasm' : pkg}-${view}.d.ts`,
        ),
      )
    const assertCached = (output, target) => {
      const label = target.includes(':') ? `"${target}"` : target
      for (const project of projects) {
        assert.ok(
          output.includes(`nx run ${project}:${label}  [local cache]`),
          `${project}:${target} did not hit cache`,
        )
      }
    }
    // A checkout can still contain the rollup emitted by the old WASM extractor config.
    mkdirSync(dist('vaultkeeper-wasm'))
    const legacyRollup = join(dist('vaultkeeper-wasm'), 'wasm-public.d.ts')
    writeFileSync(legacyRollup, 'export {};\n')
    run('build')
    assert.ok(!existsSync(legacyRollup), 'build left a legacy rollup in dist')
    const files = buildFiles()
    const build = files.map((path) => readFileSync(path))
    for (const target of ['check:api-report', 'generate:api-report']) {
      run(target)
      assertCached(run('build'), 'build')
      assert.deepEqual(buildFiles(), files, `${target} changed the packaged file set`)
      files.forEach((path, index) => assert.deepEqual(readFileSync(path), build[index], path))
      const outputs = packages.flatMap((pkg) => [model(pkg), ...rollups(pkg)])
      const expected = outputs.map((path) => readFileSync(path))
      // The build and extractor must each restore only their own artifacts.
      for (const pkg of packages) rmSync(dist(pkg), { recursive: true })
      for (const path of outputs) rmSync(path)
      assertCached(run('build'), 'build')
      for (const path of outputs) assert.ok(!existsSync(path), path)
      assertCached(run(target), target)
      outputs.forEach((path, index) => assert.deepEqual(readFileSync(path), expected[index], path))
      run('check:api-docs')
    }
    for (const pkg of packages) rmSync(model(pkg))
    const docs = run('generate:api-docs')
    assertCached(docs, 'build')
    assertCached(docs, 'generate:api-report')
    run('check:api-docs')
  } finally {
    rmSync(resolve(scratch), { recursive: true, force: true })
  }
})
