/**
 * JWE token creation and decryption using `jose` with `dir` + `A256GCM`.
 */

import { CompactEncrypt, compactDecrypt } from 'jose'
import type { LeasePresence, VaultClaims } from '../types.js'
import { InvalidTokenError } from '../errors.js'

const ALGORITHM = 'dir'
const ENCRYPTION = 'A256GCM'

/**
 * Options for token creation.
 * @internal
 */
export interface CreateTokenOptions {
  /** Optional key ID to embed in the JWE header for rotation tracking. */
  kid?: string | undefined
}

/**
 * Creates a compact JWE string from the given claims.
 *
 * Uses `dir` (direct key agreement) with `A256GCM` content encryption.
 * The 256-bit key must be exactly 32 bytes.
 *
 * @param key - 32-byte symmetric key (AES-256)
 * @param claims - VaultClaims payload to encrypt
 * @param options - Optional token creation options
 * @returns Compact JWE string
 * @internal
 */
export async function createToken(
  key: Uint8Array,
  claims: VaultClaims,
  options?: CreateTokenOptions,
): Promise<string> {
  // Runtime callers may bypass TypeScript; never coerce an invalid tier into
  // a valid identity claim (for example, an array containing 1).
  const tier: unknown = claims.tid
  if (tier !== 1 && tier !== 2 && tier !== 3) {
    throw new InvalidTokenError('Invalid trust tier')
  }
  // The wire format uses strings; the public TypeScript claims use numbers.
  const plaintext = new TextEncoder().encode(JSON.stringify({ ...claims, tid: String(tier) }))

  const header: { alg: typeof ALGORITHM; enc: typeof ENCRYPTION; kid?: string } = {
    alg: ALGORITHM,
    enc: ENCRYPTION,
  }

  if (options?.kid !== undefined) {
    header.kid = options.kid
  }

  // Crypto may outlive the manager's current snapshot during rotation.
  const operationKey = Uint8Array.from(key)
  try {
    return await new CompactEncrypt(plaintext).setProtectedHeader(header).encrypt(operationKey)
  } finally {
    operationKey.fill(0)
    plaintext.fill(0)
  }
}

/**
 * Type guard that checks whether an unknown value is a non-null object.
 */
function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Type guard for a signing lease's `pres` (most-recent presence-per-use
 * action) claim.
 */
function isLeasePresence(value: unknown): value is LeasePresence {
  if (!isObject(value)) return false
  const { op, at, method, backend } = value
  return (
    typeof op === 'string' &&
    typeof at === 'number' &&
    typeof method === 'string' &&
    typeof backend === 'string'
  )
}

/**
 * Check the original top-level tier token before JSON number rounding can hide
 * a fractional value. JSON validity is established by JSON.parse first. The
 * tokenizer also distinguishes escaped property names and nested values; Rust
 * rejects duplicate claim fields, so duplicate tier fields fail closed here.
 */
function hasValidTierSpelling(json: string): boolean {
  const tokens =
    json.match(
      /"(?:\\.|[^"\\])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}[\],:]/g,
    ) ?? []
  let depth = 0
  let key: unknown
  let expectingKey = false
  let expectingValue = false
  let seenTier = false
  for (const token of tokens) {
    if (depth === 1 && expectingKey && token.startsWith('"')) {
      key = JSON.parse(token)
      expectingKey = false
      continue
    }
    if (depth === 1 && token === ':') {
      expectingValue = true
      continue
    }
    if (depth === 1 && expectingValue) {
      if (key === 'tid') {
        if (seenTier) return false
        seenTier = true
        if (!token.startsWith('"') && token !== '1' && token !== '2' && token !== '3') return false
      }
      expectingValue = false
    }
    if (token === '{' || token === '[') {
      depth++
      if (depth === 1 && token === '{') expectingKey = true
    } else if (token === '}' || token === ']') {
      depth--
    } else if (depth === 1 && token === ',') {
      expectingKey = true
    }
  }
  return true
}

/**
 * Parses a raw JSON payload object into VaultClaims, validating that all required fields
 * are present and of the correct types. Returns `undefined` if validation fails.
 *
 * `bkd`/`val` are optional (present only for a secret claim); `kty`, `kid`,
 * `kgen`, and `pres` are the session signing-key lease fields (issue #280) —
 * all parsed and preserved here so `validateClaims` (the actual
 * secret-vs-lease business-rule chokepoint) sees the real payload shape
 * rather than one that was already silently stripped at this boundary. A
 * `kty` present but not one of the two known values fails the parse outright
 * — this mirrors the Rust core, where `ClaimsKind` has no catch-all variant
 * and `serde` rejects an unrecognized value at deserialization.
 */
function parseVaultClaims(raw: unknown): VaultClaims | undefined {
  if (!isObject(raw)) {
    return undefined
  }

  const { jti, exp, iat, sub, exe, use, tid, bkd, val, ref, kty, kid, kgen, pres } = raw

  if (typeof jti !== 'string') return undefined
  if (typeof exp !== 'number') return undefined
  if (typeof iat !== 'number') return undefined
  if (typeof sub !== 'string') return undefined
  if (typeof exe !== 'string') return undefined
  if (use !== null && typeof use !== 'number') return undefined
  // Accept tokens issued by older TypeScript versions as well as canonical strings.
  const tier = tid === '1' ? 1 : tid === '2' ? 2 : tid === '3' ? 3 : tid
  if (tier !== 1 && tier !== 2 && tier !== 3) return undefined
  if (bkd !== undefined && typeof bkd !== 'string') return undefined
  if (val !== undefined && typeof val !== 'string') return undefined
  if (typeof ref !== 'string') return undefined
  if (kty !== undefined && kty !== 'secret' && kty !== 'signing-key') return undefined
  if (kid !== undefined && typeof kid !== 'string') return undefined
  if (kgen !== undefined && typeof kgen !== 'number') return undefined
  if (pres !== undefined && !isLeasePresence(pres)) return undefined

  return {
    jti,
    exp,
    iat,
    sub,
    exe,
    use: use ?? null,
    tid: tier,
    bkd,
    val,
    ref,
    kty,
    kid,
    kgen,
    pres,
  }
}

/**
 * Decrypts a compact JWE string and returns the VaultClaims payload.
 *
 * @param key - 32-byte symmetric key (AES-256)
 * @param jwe - Compact JWE string to decrypt
 * @returns Decrypted VaultClaims
 * @throws VaultError if decryption fails or the payload is malformed
 * @internal
 */
export async function decryptToken(key: Uint8Array, jwe: string): Promise<VaultClaims> {
  let plaintext: Uint8Array
  const operationKey = Uint8Array.from(key)
  try {
    const result = await compactDecrypt(jwe, operationKey)
    plaintext = result.plaintext
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    throw new InvalidTokenError(`JWE decryption failed: ${message}`)
  } finally {
    operationKey.fill(0)
  }

  let parsed: unknown
  const json = new TextDecoder().decode(plaintext)
  plaintext.fill(0)
  try {
    parsed = JSON.parse(json)
  } catch {
    throw new InvalidTokenError('JWE payload is not valid JSON')
  }

  if (!hasValidTierSpelling(json)) {
    throw new InvalidTokenError('JWE payload does not match VaultClaims schema')
  }

  const claims = parseVaultClaims(parsed)
  if (claims === undefined) {
    throw new InvalidTokenError('JWE payload does not match VaultClaims schema')
  }

  return claims
}

/**
 * Extracts the `kid` header from a compact JWE without decrypting it.
 *
 * The protected header in compact JWE is the first Base64URL-encoded segment.
 *
 * @param jwe - Compact JWE string
 * @returns The kid value, or undefined if not present
 * @throws VaultError if the JWE structure is invalid
 * @internal
 */
export function extractKid(jwe: string): string | undefined {
  const parts = jwe.split('.')
  if (parts.length !== 5) {
    throw new InvalidTokenError('Invalid JWE compact serialization: expected 5 parts')
  }
  const headerSegment = parts[0]
  if (headerSegment === undefined || headerSegment === '') {
    throw new InvalidTokenError('Invalid JWE compact serialization: missing header segment')
  }
  let headerJson: string
  try {
    headerJson = Buffer.from(headerSegment, 'base64url').toString('utf-8')
  } catch {
    throw new InvalidTokenError('Invalid JWE compact serialization: header is not valid Base64URL')
  }

  let header: unknown
  try {
    header = JSON.parse(headerJson)
  } catch {
    throw new InvalidTokenError('Invalid JWE compact serialization: header is not valid JSON')
  }

  if (!isObject(header)) {
    return undefined
  }

  const kid = header.kid
  if (typeof kid !== 'string') {
    return undefined
  }
  return kid
}
