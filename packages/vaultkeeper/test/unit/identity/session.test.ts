import { describe, it, expect } from 'vitest'
import * as publicApi from '../../../src/index.js'
import {
  CapabilityToken,
  createCapabilityToken,
  createSigningCapabilityToken,
  validateCapabilityToken,
  isSigningClaims,
} from '../../../src/identity/session.js'
import { AuthorizationDeniedError } from '../../../src/errors.js'
import type { VaultClaims, SigningClaims } from '../../../src/identity/types.js'

const issuer = Symbol('test vault')

function makeClaims(overrides: Partial<VaultClaims> = {}): VaultClaims {
  return {
    jti: 'test-jti-001',
    exp: Math.floor(Date.now() / 1000) + 3600,
    iat: Math.floor(Date.now() / 1000),
    sub: 'test/secret',
    exe: 'dev',
    use: null,
    tid: 3,
    bkd: 'file',
    val: 'encrypted-value',
    ref: '/path/to/secret',
    ...overrides,
  }
}

describe('CapabilityToken', () => {
  it('is an instance of CapabilityToken', () => {
    const token = createCapabilityToken(makeClaims(), issuer)
    expect(token).toBeInstanceOf(CapabilityToken)
  })

  it('has no enumerable properties exposing claims', () => {
    const token = createCapabilityToken(makeClaims(), issuer)
    const keys = Object.keys(token)
    expect(keys).toHaveLength(0)
  })

  it('toString does not contain claim data', () => {
    const claims = makeClaims({ sub: 'super-secret-path' })
    const token = createCapabilityToken(claims, issuer)
    const str = token.toString()
    expect(str).not.toContain('super-secret-path')
    expect(str).not.toContain('encrypted-value')
  })

  it('cannot be JSON-serialized to reveal claims', () => {
    const token = createCapabilityToken(makeClaims({ val: 'secret-value' }), issuer)
    const serialized = JSON.stringify(token)
    expect(serialized).not.toContain('secret-value')
  })
})

// Regression guard for issue #74: the CapabilityToken doc promises there is no
// public API for reading claims, so both token helpers must stay internal — for
// different reasons. Exporting validateCapabilityToken would expose private
// admission metadata, including the asset and executable binding.
// Exporting createCapabilityToken would not read claims, but it mints a token
// around caller-supplied claims, letting callers forge tokens outside the
// authorize() flow and bypass its validation and usage tracking. Neither is
// exported.
describe('CapabilityToken public surface (issue #74)', () => {
  it('exports the CapabilityToken class', () => {
    expect('CapabilityToken' in publicApi).toBe(true)
  })

  it('does not export the internal token helpers', () => {
    // Asserts the source entrypoint's (src/index.ts) export surface. The issue
    // repro checks the built package at runtime
    // (`'validateCapabilityToken' in await import('vaultkeeper')`); both resolve
    // to the same export set, so this is the fast unit-level equivalent.
    expect('validateCapabilityToken' in publicApi).toBe(false)
    expect('createCapabilityToken' in publicApi).toBe(false)
  })
})

describe('createCapabilityToken', () => {
  it('creates a distinct token for each call', () => {
    const claims = makeClaims()
    const t1 = createCapabilityToken(claims, issuer)
    const t2 = createCapabilityToken(claims, issuer)
    expect(t1).not.toBe(t2)
  })

  it('stores admission metadata without retaining the value', () => {
    const claims = makeClaims({ sub: 'path/to/secret', jti: 'unique-id' })
    const token = createCapabilityToken(claims, issuer)
    const retrieved = validateCapabilityToken(token, issuer)
    expect(retrieved).not.toHaveProperty('val')
    expect(retrieved).toMatchObject({ sub: claims.sub, jti: claims.jti, exp: claims.exp })
  })
})

describe('validateCapabilityToken', () => {
  it('returns the admission metadata belonging to the token', () => {
    const claims = makeClaims()
    const token = createCapabilityToken(claims, issuer)
    const result = validateCapabilityToken(token, issuer)
    expect(result.jti).toBe(claims.jti)
    expect(result.sub).toBe(claims.sub)
  })

  it('rejects lookup without an issuer', () => {
    const token = createCapabilityToken(makeClaims(), issuer)
    expect(() => {
      Reflect.apply(validateCapabilityToken, undefined, [token])
    }).toThrow('Capability token was issued by another vault instance')
  })

  it('compares issuer identity even when symbols have the same description', () => {
    const token = createSigningCapabilityToken(makeSigningClaims(), issuer)
    expect(() => validateCapabilityToken(token, Symbol(issuer.description))).toThrow(
      new AuthorizationDeniedError('Capability token was issued by another vault instance'),
    )
  })

  it('throws AuthorizationDeniedError for a token not created by createCapabilityToken', () => {
    const forgery = new CapabilityToken()
    expect(() => validateCapabilityToken(forgery, issuer)).toThrow(AuthorizationDeniedError)
    expect(() => validateCapabilityToken(forgery, issuer)).toThrow(
      'Invalid or unrecognized capability token',
    )
  })

  it('throws AuthorizationDeniedError for a plain object cast-free forgery attempt', () => {
    // Simulate an attacker constructing their own CapabilityToken subclass
    class FakeToken extends CapabilityToken {}
    const fake = new FakeToken()
    expect(() => validateCapabilityToken(fake, issuer)).toThrow(AuthorizationDeniedError)
    expect(() => validateCapabilityToken(fake, issuer)).toThrow(
      'Invalid or unrecognized capability token',
    )
  })

  it('each token returns its own distinct claims', () => {
    const claimsA = makeClaims({ jti: 'token-a', sub: 'path/a' })
    const claimsB = makeClaims({ jti: 'token-b', sub: 'path/b' })
    const tokenA = createCapabilityToken(claimsA, issuer)
    const tokenB = createCapabilityToken(claimsB, issuer)

    expect(validateCapabilityToken(tokenA, issuer).jti).toBe('token-a')
    expect(validateCapabilityToken(tokenB, issuer).jti).toBe('token-b')
  })
})

function makeSigningClaims(overrides: Partial<SigningClaims> = {}): SigningClaims {
  return {
    keyType: 'signing-key',
    kid: 'test-kid',
    algorithm: 'ML-DSA-87',
    backendRef: 'signing-key:test',
    ...overrides,
  }
}

describe('isSigningClaims', () => {
  it('accepts well-formed signing claims', () => {
    expect(isSigningClaims(makeSigningClaims())).toBe(true)
  })

  it('accepts real claims from createSigningCapabilityToken', () => {
    const token = createSigningCapabilityToken(makeSigningClaims(), issuer)
    expect(isSigningClaims(validateCapabilityToken(token, issuer))).toBe(true)
  })

  it('rejects ordinary secret claims (no keyType marker)', () => {
    expect(isSigningClaims(makeClaims())).toBe(false)
  })

  it('rejects signing claims with an empty kid', () => {
    expect(isSigningClaims(makeSigningClaims({ kid: '' }))).toBe(false)
  })

  it('rejects signing claims with an empty backendRef', () => {
    expect(isSigningClaims(makeSigningClaims({ backendRef: '' }))).toBe(false)
  })

  it('rejects a claims object carrying BOTH signing markers and secret material', () => {
    // Defense in depth: a hostile/malformed object that presents the signing
    // markers but also carries a `val` secret must never be treated as a
    // signing key. Object.assign attaches `val` at runtime while keeping a
    // SigningClaims-assignable static type (no cast needed).
    const both: SigningClaims = Object.assign(makeSigningClaims(), { val: 'super-secret' })
    expect(isSigningClaims(both)).toBe(false)
  })
})
