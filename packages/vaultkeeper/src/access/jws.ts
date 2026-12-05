/**
 * Detached-payload Compact JWS assembly and verification.
 *
 * The signature format is the documented, stable contract for `sign`/`verify`:
 * a detached-payload Compact JWS (RFC 7515 §7.2.2 + RFC 7797 `b64:false`,
 * `crit:["b64"]`). The serialization is `<protected>..<signature>` with the
 * payload omitted; the algorithm is `ML-DSA-87` (FIPS 204, the CNSA 2.0
 * post-quantum signature parameter set); all encoding is base64url without
 * padding. Any JOSE library that supports `ML-DSA-87` verifies it
 * independently. Classical algorithms (Ed25519, ECDSA, RSA) are not accepted:
 * they are broken by a quantum computer, so Vaultkeeper treats them as already
 * compromised.
 *
 * Signing is performed by a caller-supplied signer so the private key can stay
 * inside the backend — this module never sees key material during signing.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7515 (JWS)
 * @see https://www.rfc-editor.org/rfc/rfc7797 (Unencoded Payload Option)
 * @internal
 */

import { Buffer } from 'node:buffer'
import { flattenedVerify, importSPKI } from 'jose'
import type { SigningAlgorithm, VerifyRequest } from '../types.js'
import { InvalidKeyMaterialError } from '../errors.js'

/**
 * Every supported signing algorithm, by its fully-specified JOSE `alg` value.
 * A fully-specified `alg` names exactly one key type, so the header alone
 * decides how the key is parsed and the signature checked.
 *
 * @internal
 */
export const SIGNING_ALGORITHMS: readonly SigningAlgorithm[] = ['ML-DSA-87']

/**
 * Whether `value` is a supported {@link SigningAlgorithm}.
 *
 * @internal
 */
export function isSigningAlgorithm(value: unknown): value is SigningAlgorithm {
  return SIGNING_ALGORITHMS.some((alg) => alg === value)
}

/** Coerce a string|Buffer payload to raw bytes (strings are UTF-8). */
function toBytes(data: string | Buffer): Buffer {
  return Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8')
}

/**
 * Build the RFC 7797 (`b64:false`) JWS Signing Input:
 * `ASCII(BASE64URL(UTF8(protected)) || '.') || payload`.
 */
function signingInput(protectedB64: string, payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from(`${protectedB64}.`, 'ascii'), payload])
}

/**
 * Assemble a detached-payload Compact JWS over `payload`, delegating the raw
 * signature to `sign` (which the backend performs so the key never leaves it).
 *
 * @param key - The signing key's `kid` and `algorithm` (from its
 *   `SigningPublicKey`); they become the `kid` and `alg` headers.
 * @param payload - The detached payload bytes.
 * @param sign - Signer that returns the raw signature over its input.
 * @returns The compact serialization `<protected>..<signature>`.
 * @internal
 */
export async function createDetachedJws(
  key: { readonly kid: string; readonly algorithm: SigningAlgorithm },
  payload: string | Buffer,
  sign: (data: Buffer) => Promise<Buffer>,
): Promise<string> {
  const header = { alg: key.algorithm, b64: false, crit: ['b64'], kid: key.kid }
  const protectedB64 = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url')
  const signature = await sign(signingInput(protectedB64, toBytes(payload)))
  return `${protectedB64}..${signature.toString('base64url')}`
}

/**
 * Check the protected header's shape and return the algorithm it names, or
 * `undefined` if the header is not acceptable. Anything that does not match is
 * treated as a non-verifying signature (not an error).
 *
 * Per RFC 7515 §4.1.11, a verifier MUST reject a JWS whose `crit` lists any
 * extension it does not understand. This verifier understands only the RFC 7797
 * `b64` extension, so `crit` must be exactly `["b64"]` — a `crit` carrying any
 * additional (un-understood) parameter, e.g. `["b64","x"]`, is rejected.
 */
function expectedHeaderAlgorithm(header: unknown): SigningAlgorithm | undefined {
  if (typeof header !== 'object' || header === null) {
    return undefined
  }
  const record: Record<string, unknown> = { ...header }
  const { alg, crit } = record
  const shapeOk =
    record.b64 === false && Array.isArray(crit) && crit.length === 1 && crit[0] === 'b64'
  return shapeOk && isSigningAlgorithm(alg) ? alg : undefined
}

/**
 * Verify a detached-payload Compact JWS against a public key, fully offline.
 *
 * Returns `false` for a signature that does not verify — a tampered payload,
 * the wrong key, or a structurally malformed JWS. Throws
 * {@link InvalidKeyMaterialError} only when the *public key* itself is not
 * parseable (or a private key was supplied), which is an operational fault
 * rather than a bad signature.
 *
 * @internal
 */
export async function verifyDetachedJws(request: VerifyRequest): Promise<boolean> {
  // Validate the JWS envelope — its structure and, critically, its declared
  // algorithm and `crit` — BEFORE parsing any key material. Only supported
  // post-quantum algorithms are accepted; an unsupported algorithm, or a `crit`
  // listing an un-understood extension, must be rejected on the envelope's own
  // terms (RFC 7515 §4.1.11 crit semantics). Doing this first guarantees a
  // malformed key can never mask that decision or be reported in its place.
  const parts = request.jws.trim().split('.')
  if (parts.length !== 3) {
    return false
  }
  const [protectedB64, middle, signatureB64] = parts
  // A detached compact JWS has an empty payload segment.
  if (protectedB64 === undefined || signatureB64 === undefined || middle !== '') {
    return false
  }

  let header: unknown
  try {
    header = JSON.parse(Buffer.from(protectedB64, 'base64url').toString('utf8'))
  } catch {
    return false
  }
  const algorithm = expectedHeaderAlgorithm(header)
  if (algorithm === undefined) {
    return false
  }

  // Only once the algorithm/envelope is accepted do we parse the public key.
  // Reject a private key supplied as the public key with a clear message — the
  // documented contract is an SPKI *public* key only.
  if (request.publicKey.includes('PRIVATE KEY')) {
    throw new InvalidKeyMaterialError(
      'A private key was supplied where an SPKI public key is required.',
    )
  }

  // Strictly parse the input as an SPKI PEM public key for the header's
  // algorithm (a fully-specified `alg` binds exactly one key type, so there is
  // no algorithm-confusion path).
  // Unlike crypto.createPublicKey(), which accepts a range of PEM/DER encodings
  // (PKCS#1, certificates, other curves), importSPKI enforces the exact
  // documented contract: anything that is not an SPKI PEM key for `algorithm`
  // — a classical Ed25519/ECDSA/RSA key, another ML-DSA parameter set, or
  // garbage — throws, and we surface it as a
  // typed InvalidKeyMaterialError (an operational fault, not a bad signature).
  let key: Awaited<ReturnType<typeof importSPKI>>
  try {
    key = await importSPKI(request.publicKey, algorithm)
  } catch {
    throw new InvalidKeyMaterialError(
      `The supplied public key is not an SPKI PEM ${algorithm} public key.`,
    )
  }

  try {
    await flattenedVerify(
      { protected: protectedB64, payload: toBytes(request.payload), signature: signatureB64 },
      key,
      { algorithms: [algorithm] },
    )
    return true
  } catch {
    return false
  }
}
