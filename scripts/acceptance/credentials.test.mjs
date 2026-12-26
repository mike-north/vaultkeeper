/**
 * The runner must not reach stored credentials: it installs the public asset
 * anonymously, reports any use of `gh` or `security`, and on macOS cannot
 * launch the keychain tool. Regression tests for `gh release download`, which
 * launched /usr/bin/security when no token was set.
 *
 * The runner is copied to a temporary tree with stand-ins for `curl` and the
 * CLI, so these tests need no network, build, or real credential tool.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const source = fileURLToPath(new URL('.', import.meta.url))
const macOnly = { skip: process.platform !== 'darwin' }

function executable(path, body) {
  writeFileSync(path, `#!/bin/sh\n${body}\n`, { mode: 0o700 })
}

/** Copy the runner beside a `curl` that logs its use and serves `<dir>/asset` if a test created it. */
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'vk-credentials-'))
  t.after(() => rmSync(dir, { recursive: true }))
  const scripts = join(dir, 'scripts', 'acceptance')
  cpSync(source, scripts, { recursive: true })
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  executable(
    join(bin, 'curl'),
    `printf '%s\\n' "$@" "token=\${GH_TOKEN-}\${GITHUB_TOKEN-}" >> '${dir}/curl-calls'
while [ "$#" -gt 0 ]; do [ "$1" = --output ] && out=$2; shift; done
printf partial > "$out"
cp '${dir}/asset' "$out" 2>/dev/null || exit 22`,
  )
  // Never fall through to real tools, even if the runner's own guard breaks.
  for (const tool of ['gh', 'security', 'cargo']) executable(join(bin, tool), 'exit 1')
  const run = (script, args, env = {}) =>
    spawnSync('bash', [join(scripts, script), ...args], {
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        GH_TOKEN: 'dummy-token',
        GITHUB_TOKEN: 'dummy-token',
        ...env,
      },
    })
  return { dir, scripts, run }
}

test('installs the public asset without credentials or credential tools', (t) => {
  const { dir, run } = fixture(t)
  executable(join(dir, 'asset'), 'exit 0')
  const { stdout } = run('mvp.sh', ['--expect-red'])
  assert.match(stdout, /^UNEXPECTED PASS prebuilt-install/m, 'the stand-in asset was installed')
  assert.match(stdout, /^PASS credential-tools$/m)
  const calls = readFileSync(join(dir, 'curl-calls'), 'utf8').trimEnd().split('\n')
  assert.equal(calls[0], '-q', 'user configuration is ignored')
  assert.equal(calls.at(-1), 'token=', 'no token reaches the download')
  assert.match(calls.at(-2), /^https:\/\/github\.com\/mike-north\/vaultkeeper\/releases\//)
  assert.ok(!calls.some((arg) => /^(-u|-n|-H|-E|--user|--netrc|--header|--cert)/.test(arg)))
})

test('fails without leaving a binary when no asset is published', (t) => {
  const { dir, run } = fixture(t)
  const dest = join(dir, 'dest')
  mkdirSync(dest)
  assert.notEqual(run('install-release.sh', [dest]).status, 0)
  assert.deepEqual(readdirSync(dest), [])
})

test('reports a runner that calls gh, even when the step itself is pending', (t) => {
  const { dir, scripts, run } = fixture(t)
  executable(join(dir, 'asset'), 'exit 0')
  const install = join(scripts, 'install-release.sh')
  const original = readFileSync(install, 'utf8')
  const changed = original.replace('dest=$1\n', 'dest=$1\ngh release download || true\n')
  assert.notEqual(changed, original)
  writeFileSync(install, changed)
  const result = run('mvp.sh', ['--expect-red'])
  assert.equal(result.status, 1)
  assert.match(result.stdout, /^FAIL credential-tools$/m)
})

test('blocks launches by absolute path on macOS', macOnly, (t) => {
  const { dir, scripts, run } = fixture(t)
  const denied = join(dir, 'vk-mvp-exec-probe')
  const allowed = join(dir, 'allowed-probe')
  executable(denied, `: > '${dir}/denied-ran'`)
  executable(allowed, `: > '${dir}/allowed-ran'`)
  executable(join(dir, 'asset'), `'${allowed}'\n'${denied}'\nexit 0`)
  run('mvp.sh', ['--expect-red'])
  assert.ok(existsSync(join(dir, 'allowed-ran')), 'the asset ran')
  assert.ok(!existsSync(join(dir, 'denied-ran')), 'the denied program did not run')
  // The probe shares one rule with the keychain tool, which is never launched here.
  const profile = readFileSync(join(scripts, 'no-keychain.sb'), 'utf8')
  assert.match(profile, /\(deny process-exec\s+\(literal "\/usr\/bin\/security"\)/)
})

test('refuses to run on macOS when the sandbox is not in force', macOnly, (t) => {
  const { dir, run } = fixture(t)
  const result = run('mvp.sh', ['--expect-red'], { VK_MVP_SANDBOXED: '1' })
  assert.equal(result.status, 1)
  assert.match(result.stderr, /FAIL keychain-sandbox/)
  assert.ok(!existsSync(join(dir, 'curl-calls')), 'no step ran')
})
