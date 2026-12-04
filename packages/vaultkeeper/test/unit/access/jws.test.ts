/**
 * Unit tests for the detached-payload Compact JWS assembly and verification.
 *
 * The signature contract is a detached-payload Compact JWS: RFC 7515 §7.2.2
 * plus the RFC 7797 unencoded-payload option (`b64:false`, `crit:["b64"]`),
 * `alg:ML-DSA-87`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7515 (JWS)
 * @see https://www.rfc-editor.org/rfc/rfc7797 (Unencoded Payload Option)
 */

import * as crypto from 'node:crypto'
import { describe, it, expect } from 'vitest'
import { CompactSign, flattenedVerify, importPKCS8, importSPKI } from 'jose'
import { createDetachedJws, verifyDetachedJws } from '../../../src/access/jws.js'
import { InvalidKeyMaterialError } from '../../../src/errors.js'

function makeMlDsa87(): {
  privateKey: crypto.KeyObject
  publicKeyPem: string
} {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ml-dsa-87')
  return {
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  }
}

/** A backend-style signer: raw ML-DSA-87 signature over the given bytes. */
function mlDsaSigner(privateKey: crypto.KeyObject): (data: Buffer) => Promise<Buffer> {
  return (data: Buffer) => Promise.resolve(crypto.sign(null, data, privateKey))
}

const KID = 'test-kid'
const KEY = { kid: KID, algorithm: 'ML-DSA-87' } as const

describe('createDetachedJws', () => {
  it('produces the detached compact form <protected>..<signature>', async () => {
    const { privateKey } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'hello', mlDsaSigner(privateKey))
    const parts = jws.split('.')
    // RFC 7515 §7.2.2 detached: three parts, empty middle (payload) segment.
    expect(parts).toHaveLength(3)
    expect(parts[1]).toBe('')
  })

  it('sets the documented protected header (alg ML-DSA-87, b64:false, crit:["b64"], kid)', async () => {
    const { privateKey } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'hello', mlDsaSigner(privateKey))
    const header: unknown = JSON.parse(
      Buffer.from(jws.split('.')[0] ?? '', 'base64url').toString('utf8'),
    )
    expect(header).toEqual({ alg: 'ML-DSA-87', b64: false, crit: ['b64'], kid: KID })
  })

  // ML-DSA signing is hedged (randomized) in Node, so two signatures over the
  // same input differ. The byte-level contract with jose is the protected
  // header and the detached serialization; both signatures must verify.
  it('matches jose CompactSign byte-for-byte in the protected header, and both verify', async () => {
    const { privateKey, publicKeyPem } = makeMlDsa87()
    const payload = Buffer.from('payload.with.dots\nand newline', 'utf8')
    const ours = await createDetachedJws(KEY, payload, mlDsaSigner(privateKey))
    const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
    const joseCompact = await new CompactSign(payload)
      .setProtectedHeader({ alg: 'ML-DSA-87', b64: false, crit: ['b64'], kid: KID })
      .sign(await importPKCS8(pkcs8Pem, 'ML-DSA-87'))
    const [joseProtected, , joseSignature] = joseCompact.split('.')
    expect(ours.split('.')[0]).toBe(joseProtected)
    const joseDetached = `${joseProtected ?? ''}..${joseSignature ?? ''}`
    await expect(verifyDetachedJws({ payload, jws: ours, publicKey: publicKeyPem })).resolves.toBe(
      true,
    )
    await expect(
      verifyDetachedJws({ payload, jws: joseDetached, publicKey: publicKeyPem }),
    ).resolves.toBe(true)
  })

  // AC5: the documented format alone suffices — a generic JOSE verify path
  // (jose flattenedVerify) that never touches vaultkeeper's verify succeeds.
  it('output verifies with a third-party JOSE flattenedVerify path', async () => {
    const { privateKey, publicKeyPem } = makeMlDsa87()
    const payload = Buffer.from('third-party-check', 'utf8')
    const jws = await createDetachedJws(KEY, payload, mlDsaSigner(privateKey))
    const [protectedB64, , signature] = jws.split('.')
    const result = await flattenedVerify(
      { protected: protectedB64 ?? '', payload, signature: signature ?? '' },
      await importSPKI(publicKeyPem, 'ML-DSA-87'),
    )
    expect(Buffer.from(result.payload).toString('utf8')).toBe('third-party-check')
  })
})

describe('verifyDetachedJws', () => {
  it('returns true for a valid signature over the same payload', async () => {
    const { privateKey, publicKeyPem } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'the-payload', mlDsaSigner(privateKey))
    await expect(
      verifyDetachedJws({ payload: 'the-payload', jws, publicKey: publicKeyPem }),
    ).resolves.toBe(true)
  })

  it('returns false for a tampered payload', async () => {
    const { privateKey, publicKeyPem } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'the-payload', mlDsaSigner(privateKey))
    await expect(
      verifyDetachedJws({ payload: 'the-payload-x', jws, publicKey: publicKeyPem }),
    ).resolves.toBe(false)
  })

  it('returns false for the wrong public key', async () => {
    const { privateKey } = makeMlDsa87()
    const other = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'p', mlDsaSigner(privateKey))
    await expect(
      verifyDetachedJws({ payload: 'p', jws, publicKey: other.publicKeyPem }),
    ).resolves.toBe(false)
  })

  it('returns false for a JWS with the wrong number of segments', async () => {
    const { publicKeyPem } = makeMlDsa87()
    await expect(
      verifyDetachedJws({ payload: 'p', jws: 'a.b', publicKey: publicKeyPem }),
    ).resolves.toBe(false)
  })

  it('returns false for a non-detached JWS (non-empty payload segment)', async () => {
    const { privateKey, publicKeyPem } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'p', mlDsaSigner(privateKey))
    const [protectedB64, , signature] = jws.split('.')
    const nonDetached = `${protectedB64 ?? ''}.cGF5bG9hZA.${signature ?? ''}`
    await expect(
      verifyDetachedJws({ payload: 'p', jws: nonDetached, publicKey: publicKeyPem }),
    ).resolves.toBe(false)
  })

  it('returns false for a header with a disallowed alg', async () => {
    const { publicKeyPem } = makeMlDsa87()
    // Hand-build a header claiming HS256 (not ML-DSA-87); signature is irrelevant
    // because header validation rejects it before verification.
    const header = Buffer.from(
      JSON.stringify({ alg: 'HS256', b64: false, crit: ['b64'] }),
    ).toString('base64url')
    await expect(
      verifyDetachedJws({ payload: 'p', jws: `${header}..AAAA`, publicKey: publicKeyPem }),
    ).resolves.toBe(false)
  })

  // The algorithm/envelope is validated BEFORE any key material is parsed, so a
  // malformed key can never mask (or be reported in place of) an unsupported
  // algorithm. With a disallowed alg AND an unparseable key, the result is the
  // algorithm decision — the documented invalid-signature outcome (`false`) —
  // not the key-parse error (InvalidKeyMaterialError), and never an accepted
  // signature. (Mirrors the algorithm-before-key-parsing guarantee from #186.)
  it('rejects a disallowed algorithm before parsing key material, even when the key is also unparseable', async () => {
    const header = Buffer.from(
      JSON.stringify({ alg: 'HS256', b64: false, crit: ['b64'] }),
    ).toString('base64url')
    const result = verifyDetachedJws({
      payload: 'p',
      jws: `${header}..AAAA`,
      publicKey: 'not-a-parseable-key',
    })
    // Resolves to false (algorithm rejected) — does NOT throw the key error.
    await expect(result).resolves.toBe(false)
  })

  // RFC 7515 §4.1.11: a verifier must reject a JWS whose `crit` lists any
  // extension it does not understand. We understand only `b64`, so `crit` must
  // be exactly ["b64"] — these two failure shapes verify to `false`, not an
  // accepted signature.
  it('returns false when crit carries an un-understood extension (["b64","x"])', async () => {
    const { publicKeyPem } = makeMlDsa87()
    const header = Buffer.from(
      JSON.stringify({ alg: 'ML-DSA-87', b64: false, crit: ['b64', 'x'] }),
    ).toString('base64url')
    await expect(
      verifyDetachedJws({ payload: 'p', jws: `${header}..AAAA`, publicKey: publicKeyPem }),
    ).resolves.toBe(false)
  })

  it('returns false when crit does not contain b64 (["x"])', async () => {
    const { publicKeyPem } = makeMlDsa87()
    const header = Buffer.from(
      JSON.stringify({ alg: 'ML-DSA-87', b64: false, crit: ['x'] }),
    ).toString('base64url')
    await expect(
      verifyDetachedJws({ payload: 'p', jws: `${header}..AAAA`, publicKey: publicKeyPem }),
    ).resolves.toBe(false)
  })

  it('throws InvalidKeyMaterialError for an unparseable public key', async () => {
    const { privateKey } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'p', mlDsaSigner(privateKey))
    await expect(
      verifyDetachedJws({ payload: 'p', jws, publicKey: 'not-a-pem' }),
    ).rejects.toBeInstanceOf(InvalidKeyMaterialError)
  })

  it('throws InvalidKeyMaterialError when a private key is supplied as public', async () => {
    const { privateKey } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'p', mlDsaSigner(privateKey))
    const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
    await expect(
      verifyDetachedJws({ payload: 'p', jws, publicKey: privatePem }),
    ).rejects.toBeInstanceOf(InvalidKeyMaterialError)
  })

  // The documented contract is an SPKI PEM public key. A non-SPKI encoding must
  // be rejected as a typed operational fault, not silently accepted — otherwise
  // the documented third-party-verify contract is weaker than it claims.
  it('throws InvalidKeyMaterialError for a PKCS#1 (non-SPKI) public key', async () => {
    const { privateKey } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'p', mlDsaSigner(privateKey))
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    const pkcs1Pem = rsa.publicKey.export({ type: 'pkcs1', format: 'pem' }).toString()
    expect(pkcs1Pem).toContain('BEGIN RSA PUBLIC KEY')
    await expect(
      verifyDetachedJws({ payload: 'p', jws, publicKey: pkcs1Pem }),
    ).rejects.toBeInstanceOf(InvalidKeyMaterialError)
  })

  it('throws InvalidKeyMaterialError for a valid SPKI key of the wrong type (RSA)', async () => {
    const { privateKey } = makeMlDsa87()
    const jws = await createDetachedJws(KEY, 'p', mlDsaSigner(privateKey))
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    const rsaSpkiPem = rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString()
    expect(rsaSpkiPem).toContain('BEGIN PUBLIC KEY')
    await expect(
      verifyDetachedJws({ payload: 'p', jws, publicKey: rsaSpkiPem }),
    ).rejects.toBeInstanceOf(InvalidKeyMaterialError)
  })
})
