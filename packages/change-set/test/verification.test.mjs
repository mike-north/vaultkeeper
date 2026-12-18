import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { buildRevocation, buildStatement, verifySeal } from '../src/index.ts'
import spec004 from './spec-004.json' with { type: 'json' }
import vector from './verification.json' with { type: 'json' }

for (const { subjects, fields, payload, proofs } of spec004.trees) {
  test(`builds the shared tree and proofs for ${subjects.length} subjects`, () => {
    const built = buildStatement(fields, [...subjects].reverse())
    assert.equal(built.payload, payload)
    assert.deepEqual(built.proofs, proofs)
  })
}

for (const fixture of [vector, spec004]) {
  registerCases(fixture)
}

function registerCases(vector) {
  for (const entry of vector.cases) {
    test(entry.name, () => {
      const seal = { ...vector.seal, ...entry.seal }
      if (entry.proofJson !== undefined) seal.proof = JSON.parse(entry.proofJson)
      const { revocations, ...settings } = entry.config
      const config = {
        ...vector.config,
        ...settings,
        revocations: revocations?.map((index) => vector.revocations[index]),
      }
      if (entry.assurancePin) config.pins = [vector.assurancePin]
      if (entry.pin) config.pins = [{ ...config.pins[0], ...entry.pin }]
      const verify = () =>
        verifySeal(
          seal,
          entry.id ?? vector.seal.subject.id,
          Buffer.from(entry.digest ?? vector.seal.subject.digest, 'base64url'),
          config,
        )
      if (entry.expected === 'load-error')
        assert.throws(verify, { name: 'TypeError', message: /revocation/iu })
      else if (entry.expected === 'config-error')
        assert.throws(verify, { name: 'TypeError', message: /Invalid verification config/u })
      else assert.equal(verify(), entry.expected)
    })
  }
}

test('builds canonical revocation payloads', () => {
  for (const { payload } of vector.revocations) {
    const { v, typ, ...metadata } = JSON.parse(payload)
    assert.equal(v, 1)
    assert.equal(typ, 'vk.revocation')
    assert.equal(buildRevocation(metadata), payload)
  }
})
