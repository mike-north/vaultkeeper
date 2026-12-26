/**
 * The audit step must notice a leaked value and any use missing from its log.
 * Records are written by hand from the audit log contract.
 *
 * @see ../../docs/specs/001-surface-governance.md
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const script = fileURLToPath(new URL('audit.mjs', import.meta.url))
const secret = 'vk-mvp-synthetic-secret-83f6'

/** One record line; native profile reads carry no `attemptId`. */
function line(digest, outcome, fields = {}) {
  const record = { schemaVersion: 1, requestDigest: digest, decision: 'allow', reason: 'allowed' }
  return `${JSON.stringify({ ...record, outcome, ...fields })}\n`
}

const stored = line('a1', 'decision')
const profileUse = line('b2', 'decision') + line('b2', 'released')
const setupUse = line('c3', 'decision') + line('c3', 'released')
const attempt = { attemptId: 'e5' }
const fetchUse = line('d4', 'decision', attempt) + line('d4', 'released', attempt)

/** Lay out the logs a run leaves behind, optionally replacing the records a use added. */
function fixture(t, { profile = profileUse, fetch = fetchUse } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'vk-audit-'))
  t.after(() => rmSync(dir, { recursive: true }))
  const native = join(dir, 'keeper-audit.jsonl')
  const node = join(dir, 'keeper-audit-node.jsonl')
  writeFileSync(join(dir, 'profile-run.audit-before'), stored)
  writeFileSync(join(dir, 'profile-run.audit-after'), stored + profile)
  writeFileSync(native, stored + profile)
  writeFileSync(join(dir, 'embedded-fetch.audit-before'), setupUse)
  writeFileSync(join(dir, 'embedded-fetch.audit-after'), setupUse + fetch)
  writeFileSync(node, setupUse + fetch)
  const run = () =>
    spawnSync(process.execPath, [script], {
      encoding: 'utf8',
      env: { ...process.env, VAULTKEEPER_CONFIG_DIR: dir, MVP_DIR: dir },
    })
  return { dir, native, node, run }
}

function assertRefused(result, reason) {
  assert.equal(result.status, 1)
  assert.match(result.stderr, reason)
  assert.ok(!result.stderr.includes(secret), 'the report must not repeat the value')
}

test('accepts logs that record a release for each use', (t) => {
  const { native, run } = fixture(t)
  // Later uses may append to a log after the copies were taken.
  appendFileSync(native, line('f6', 'decision'))
  const result = run()
  assert.equal(result.status, 0, result.stderr)
})

test('rejects the secret in the SDK audit log', (t) => {
  const { node, run } = fixture(t)
  appendFileSync(node, secret)
  assertRefused(run(), /keeper-audit-node\.jsonl contains the secret/)
})

test('rejects the secret in the native audit log', (t) => {
  const { native, run } = fixture(t)
  appendFileSync(native, secret)
  assertRefused(run(), /keeper-audit\.jsonl contains the secret/)
})

test('rejects a missing SDK audit log', (t) => {
  const { node, run } = fixture(t)
  rmSync(node)
  assertRefused(run(), /keeper-audit-node\.jsonl .*could not be read/)
})

test('rejects a native audit log without the profile run records', (t) => {
  const { dir, native, run } = fixture(t)
  copyFileSync(join(dir, 'profile-run.audit-before'), native)
  assertRefused(run(), /keeper-audit\.jsonl lost records/)
})

test('rejects a use that added no records', (t) => {
  assertRefused(fixture(t, { profile: '' }).run(), /profile-run added no released attempt/)
  assertRefused(fixture(t, { fetch: '' }).run(), /embedded-fetch added no released attempt/)
})

test('rejects a use that was decided but never released, or was voided', (t) => {
  const decided = line('d4', 'decision', attempt)
  assertRefused(fixture(t, { fetch: decided }).run(), /embedded-fetch added no released/)
  const voided = fetchUse + line('d4', 'voided', attempt)
  assertRefused(fixture(t, { fetch: voided }).run(), /embedded-fetch added no released/)
})
