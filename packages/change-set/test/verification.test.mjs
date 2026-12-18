import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { buildRevocation, buildStatement, verifySeal } from '../src/index.ts'
import spec004 from './spec-004.json' with { type: 'json' }
import tree from './tree.json' with { type: 'json' }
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
        revocations: Array.isArray(revocations)
          ? revocations.map((index) => vector.revocations[index])
          : revocations,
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

for (const { assuranceContainers, accepted } of vector.builderDepths) {
  test(`builds payload at depth ${assuranceContainers + 1} only within the nesting limit`, () => {
    const { fields, subjects } = tree
    let assurance = {}
    for (let depth = 1; depth < assuranceContainers; depth++) assurance = { nested: assurance }
    const build = () => buildStatement({ ...fields, assurance }, subjects)
    if (accepted) assert.doesNotThrow(build)
    else assert.throws(build, { name: 'TypeError', message: /JSON nesting limit/u })
  })
}

test('rejects class instances in verification config records', () => {
  class Config {
    constructor(properties) {
      Object.assign(this, properties)
    }
  }

  for (const config of [
    { ...vector.config, minimumSequences: new Map([['target', 1]]) },
    new Config(vector.config),
    { ...vector.config, pins: [new Config(vector.config.pins[0])] },
  ]) {
    assert.throws(
      () =>
        verifySeal(
          vector.seal,
          vector.seal.subject.id,
          Buffer.from(vector.seal.subject.digest, 'base64url'),
          config,
        ),
      { name: 'TypeError', message: /Invalid verification config/u },
    )
  }
})

test('accepts null-prototype verification config records', () => {
  const config = {
    ...vector.config,
    minimumSequences: { __proto__: null, target: 0 },
    pins: vector.config.pins.map((pin) => ({ __proto__: null, ...pin })),
  }
  const { id, digest } = vector.seal.subject
  assert.equal(verifySeal(vector.seal, id, Buffer.from(digest, 'base64url'), config), null)
})

test('reads each minimum sequence once and enforces the captured minimum', () => {
  let reads = 0
  const config = {
    ...vector.config,
    minimumSequences: {
      get target() {
        return ++reads === 1 ? 1 : NaN
      },
    },
  }
  const { id, digest } = vector.seal.subject
  assert.throws(() => verifySeal(vector.seal, id, Buffer.from(digest, 'base64url'), config), {
    name: 'TypeError',
    message: /Revocation sequence below minimum/u,
  })
  assert.equal(reads, 1)
})

{
  const { fields, subjects } = tree
  const { v, typ, ...metadata } = JSON.parse(vector.revocations[0].payload)
  for (const [name, build] of [
    [
      'assurance entries',
      () => buildStatement({ ...fields, assurance: { x: Array(2) } }, subjects),
    ],
    [
      'subjects with inherited entries',
      () => buildStatement(fields, Object.setPrototypeOf(Array(1), [subjects[0]])),
    ],
    ['revocation entries', () => buildRevocation({ ...metadata, revokes: Array(1) })],
  ]) {
    test(`builder rejects sparse ${name}`, () => assert.throws(build, TypeError))
  }
}

test('rejects non-index properties on verification revocation arrays', () => {
  const { id, digest } = vector.seal.subject
  for (const revocations of [
    Object.assign([], {
      *[Symbol.iterator]() {
        yield vector.revocations[0]
      },
    }),
    Object.assign([], { extra: true }),
  ]) {
    assert.throws(
      () =>
        verifySeal(vector.seal, id, Buffer.from(digest, 'base64url'), {
          ...vector.config,
          revocations,
        }),
      TypeError,
    )
  }
})

function changingLength(entries, laterLength) {
  let reads = 0
  return new Proxy(entries, {
    get(target, key, receiver) {
      if (key === 'length' && reads++ > 0) return laterLength
      return Reflect.get(target, key, receiver)
    },
  })
}

test('builds approvals from a single subject snapshot', () => {
  const { fields, subjects } = tree
  const entries = [{ ...subjects[0] }]
  assert.equal(
    buildStatement(fields, changingLength(entries, 4097)).payload,
    buildStatement(fields, entries).payload,
  )
})

test('builds revocations from a single entry snapshot', () => {
  const { v, typ, ...metadata } = JSON.parse(vector.revocations[0].payload)
  assert.equal(
    buildRevocation({ ...metadata, revokes: changingLength(metadata.revokes, 1025) }),
    buildRevocation(metadata),
  )
})
