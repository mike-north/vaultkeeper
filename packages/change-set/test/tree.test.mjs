import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { buildStatement } from '../src/index.ts'
import vector from './tree.json' with { type: 'json' }

test('canonical statement and RFC 9162 proof match the shared vector', () => {
  const { subjects, fields, payload, proof } = vector
  for (const input of [subjects, [...subjects].reverse()]) {
    const built = buildStatement(fields, input)
    assert.equal(built.payload, payload)
    assert.deepEqual(built.proofs[0], proof)
  }
  for (const input of [
    [],
    [subjects[0], subjects[0]],
    [{ id: 'a' }],
    ...['e\u0301', '\u0001', '\u200d'].map((id) => [{ ...subjects[0], id }]),
    Array(4097).fill(subjects[0]),
  ]) {
    assert.throws(() => buildStatement(fields, input))
  }
})

test('builds proofs for 4096 subjects without quadratic slowdown', () => {
  const subjects = Array.from({ length: 4096 }, (_, index) => ({
    id: String(index).padStart(4, '0'),
    digest: vector.subjects[0].digest,
  }))
  buildStatement(vector.fields, subjects.slice(0, 128))
  const start = performance.now()
  const { proofs } = buildStatement(vector.fields, subjects)
  const elapsed = performance.now() - start
  assert.equal(proofs.length, 4096)
  assert.equal(proofs.at(-1).siblings.length, 12)
  assert.ok(elapsed < 700, `built in ${elapsed.toFixed(1)} ms`)
})
