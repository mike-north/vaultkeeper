import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { buildRevocation, verifySeal } from '../src/index.ts'
import vector from './verification.json' with { type: 'json' }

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
    if (entry.expected === 'load-error') assert.throws(verify, TypeError)
    else if (entry.expected === 'config-error')
      assert.throws(verify, { name: 'TypeError', message: /Invalid verification config/u })
    else assert.equal(verify(), entry.expected)
  })
}

test('builds canonical revocation payloads', () => {
  for (const { payload } of vector.revocations) {
    const { v, typ, ...metadata } = JSON.parse(payload)
    assert.equal(v, 1)
    assert.equal(typ, 'vk.revocation')
    assert.equal(buildRevocation(metadata), payload)
  }
})
