/**
 * Cross-language wire-compatibility tests for the detached-payload Compact
 * JWS contract (issue #237, AC4).
 *
 * There is no CLI or WASM surface for signing yet, so genuine
 * cross-verification can't be driven through the compiled binary the way
 * `packages/cli-tests`' conformance suite drives other commands. Instead, both
 * language implementations independently consume the SAME committed fixtures
 * in `crates/vaultkeeper-core/tests/fixtures/signing/` as the shared source of
 * truth:
 *
 * - `vectors.json` is produced by this TS module (see `generate-vectors.mts`).
 *   The Rust core verifies every vector ("TS signs, Rust verifies") and
 *   reproduces every protected header byte-for-byte.
 * - `rust-vectors.json` is produced by the Rust core's `create_detached_jws`
 *   (see `crates/vaultkeeper-core/tests/unit_tests.rs`, `mod signing`), which
 *   signs deterministically, so the Rust suite checks it byte-for-byte. This
 *   file verifies every one of them with the jose-backed `verifyDetachedJws`
 *   ("Rust signs, jose verifies").
 *
 * ML-DSA signatures are not byte-reproducible across runtimes: Node uses the
 * FIPS 204 hedged variant and Rust the deterministic one. So signature bytes
 * are checked by verification, and only headers by byte equality.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7515#section-7.2.2 (RFC 7515 §7.2.2 detached-payload Compact JWS)
 * @see https://www.rfc-editor.org/rfc/rfc7797 (RFC 7797 `b64:false` unencoded payload option)
 * @see https://csrc.nist.gov/pubs/fips/204/final (FIPS 204 ML-DSA)
 * @see ../../../../../crates/vaultkeeper-core/tests/fixtures/signing/generate-vectors.mts
 */
import * as crypto from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, it, expect } from 'vitest'
import { createDetachedJws, verifyDetachedJws } from '../../../src/access/jws.js'

interface GoldenVector {
  name: string
  kid: string
  payloadBase64: string
  jws: string
}

function isGoldenVector(value: unknown): value is GoldenVector {
  return (
    value !== null &&
    typeof value === 'object' &&
    'name' in value &&
    typeof value.name === 'string' &&
    'kid' in value &&
    typeof value.kid === 'string' &&
    'payloadBase64' in value &&
    typeof value.payloadBase64 === 'string' &&
    'jws' in value &&
    typeof value.jws === 'string'
  )
}

function readGoldenVectors(path: string): GoldenVector[] {
  const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'))
  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    !('vectors' in parsed) ||
    !Array.isArray(parsed.vectors) ||
    !parsed.vectors.every(isGoldenVector)
  ) {
    throw new Error(`${path} does not match the expected golden-vector shape`)
  }
  return parsed.vectors
}

const here = dirname(fileURLToPath(import.meta.url))
const fixturesDir = join(here, '../../../../../crates/vaultkeeper-core/tests/fixtures/signing')

const keyFixturesDir = join(fixturesDir, '../../../../vaultkeeper-custody/tests/fixtures/signing')
const publicKeyPem = readFileSync(join(keyFixturesDir, 'ml-dsa-87-test-key.spki.pem'), 'utf8')
const privateKeyPem = readFileSync(join(keyFixturesDir, 'ml-dsa-87-test-key.pkcs8.pem'), 'utf8')
const vectors = readGoldenVectors(join(fixturesDir, 'vectors.json'))
const rustVectors = readGoldenVectors(join(fixturesDir, 'rust-vectors.json'))

function protectedHeader(jws: string): string | undefined {
  return jws.split('.')[0]
}

describe('detached-JWS golden vectors (shared with the Rust core)', () => {
  it('has at least the four documented payload shapes', () => {
    const names = vectors.map((v) => v.name).sort()
    expect(names).toEqual(['ascii', 'binary', 'empty', 'utf8-multibyte'].sort())
  })

  it('every vector carries the real derived kid, not an arbitrary label', () => {
    // Regression for a review finding on #237: `kid` must be
    // base64url(sha384(spkiDer)) — the same derivation as `computeKid` in
    // packages/vaultkeeper/src/backend/file-backend.ts — not a hand-picked
    // string. An arbitrary kid would let the vectors pass even if the wrong
    // kid were embedded for a given key.
    const spkiDer = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' })
    const expectedKid = crypto.createHash('sha384').update(spkiDer).digest('base64url')
    for (const vector of vectors) {
      expect(vector.kid).toBe(expectedKid)
    }
  })

  it.each(vectors.map((v) => [v.name, v] as const))(
    'verifyDetachedJws accepts the "%s" vector',
    async (_name, vector) => {
      const payload = Buffer.from(vector.payloadBase64, 'base64')
      const verified = await verifyDetachedJws({
        payload,
        jws: vector.jws,
        publicKey: publicKeyPem,
      })
      expect(verified).toBe(true)
    },
  )

  it.each(vectors.map((v) => [v.name, v] as const))(
    're-signing the "%s" vector reproduces its protected header and verifies',
    async (_name, vector) => {
      const payload = Buffer.from(vector.payloadBase64, 'base64')
      const jws = await createDetachedJws(
        { kid: vector.kid, algorithm: 'ML-DSA-87' },
        payload,
        (data) => Promise.resolve(crypto.sign(null, data, privateKeyPem)),
      )
      expect(protectedHeader(jws)).toBe(protectedHeader(vector.jws))
      expect(await verifyDetachedJws({ payload, jws, publicKey: publicKeyPem })).toBe(true)
    },
  )

  it.each(rustVectors.map((v) => [v.name, v] as const))(
    'verifyDetachedJws accepts the Rust-signed "%s" vector',
    async (_name, vector) => {
      const payload = Buffer.from(vector.payloadBase64, 'base64')
      expect(protectedHeader(vector.jws)).toBe(
        protectedHeader(vectors.find((v) => v.name === vector.name)?.jws ?? ''),
      )
      const verified = await verifyDetachedJws({
        payload,
        jws: vector.jws,
        publicKey: publicKeyPem,
      })
      expect(verified).toBe(true)
    },
  )

  it('rejects a golden vector whose payload has been tampered with', async () => {
    const vector = vectors.find((v) => v.name === 'ascii')
    if (!vector) throw new Error('ascii vector must exist')
    const verified = await verifyDetachedJws({
      payload: Buffer.from('a completely different payload'),
      jws: vector.jws,
      publicKey: publicKeyPem,
    })
    expect(verified).toBe(false)
  })
})
