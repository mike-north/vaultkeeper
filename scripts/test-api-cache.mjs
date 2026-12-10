/** Verifies that cached API extraction restores the declarations and models it produces. */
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

test('cached API extraction restores declaration rollups and documentation models', () => {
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
          'dist',
          `${pkg === 'vaultkeeper-wasm' ? 'wasm' : pkg}-${view}.d.ts`,
        ),
      )
    const assertCached = (output, target) => {
      for (const project of projects) {
        assert.ok(
          output.includes(`nx run ${project}:"${target}"  [local cache]`),
          `${project}:${target} did not hit cache`,
        )
      }
    }
    run('build')
    for (const target of ['check:api-report', 'generate:api-report']) {
      run(target)
      const outputs = packages.flatMap((pkg) => [model(pkg), ...rollups(pkg)])
      const expected = outputs.map((path) => readFileSync(path))
      // A build cache hit must leave rollup restoration to the extraction task.
      for (const pkg of packages)
        rmSync(join(workspace, 'packages', pkg, 'dist'), { recursive: true })
      for (const pkg of packages) rmSync(model(pkg))
      run('build')
      for (const path of packages.flatMap(rollups)) assert.ok(!existsSync(path), path)
      assertCached(run(target), target)
      outputs.forEach((path, index) => assert.deepEqual(readFileSync(path), expected[index], path))
      run('check:api-docs')
    }
    for (const pkg of packages) rmSync(model(pkg))
    assertCached(run('generate:api-docs'), 'generate:api-report')
    run('check:api-docs')
  } finally {
    rmSync(resolve(scratch), { recursive: true, force: true })
  }
})
