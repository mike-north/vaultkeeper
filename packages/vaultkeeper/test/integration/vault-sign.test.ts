/**
 * Integration tests for the VaultKeeper signing surface.
 *
 * Exercises the full flow against a real (file) signing backend:
 *   createSigningKey → exportPublicKey → authorizeSigningKey → sign → verify.
 *
 * The signature format is a detached-payload Compact JWS (RFC 7515 §7.2.2 +
 * RFC 7797 b64:false, crit:["b64"], alg ML-DSA-87).
 *
 * @see https://www.rfc-editor.org/rfc/rfc7515
 * @see https://www.rfc-editor.org/rfc/rfc7797
 */

import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import * as crypto from 'node:crypto'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { decodeProtectedHeader, flattenedVerify } from 'jose'
import { VaultKeeper } from '../../src/index.js'
import {
  AuthorizationDeniedError,
  BackendLockedError,
  InvalidAlgorithmError,
  InvalidKeyMaterialError,
  NotCapableError,
  SigningNotSupportedError,
} from '../../src/errors.js'
import { FileBackend } from '../../src/backend/file-backend.js'
import * as session from '../../src/identity/session.js'
import * as backendTypes from '../../src/backend/types.js'
import { BackendRegistry } from '../../src/backend/registry.js'
import { MockPresenceBackend } from '../helpers/presence-backend.js'

let storageDir: string

async function createVault(): Promise<VaultKeeper> {
  return VaultKeeper.init({
    skipDoctor: true,
    backend: new FileBackend(storageDir),
    configDir: storageDir,
  })
}

beforeEach(async () => {
  storageDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-vault-sign-'))
})

afterEach(async () => {
  vi.restoreAllMocks()
  await fs.rm(storageDir, { recursive: true, force: true })
})

describe('VaultKeeper signing integration', () => {
  it.each(['suite', 'publicKey', 'outcome'] as const)(
    'preserves typed and redacts foreign lazy %s failures',
    async (field) => {
      for (const typed of [true, false]) {
        const backend = new FileBackend(storageDir)
        const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
        await vault.createSigningKey('approval', 'ML-DSA-87')
        const token = await vault.authorizeSigningKey('approval')
        const failure = typed ? new BackendLockedError('unlock', true) : new Error('private detail')
        const lazy = () => {
          throw failure
        }
        if (field === 'suite') {
          const suites = ['ML-DSA-87'] as const
          Object.defineProperty(suites, 0, { get: lazy })
          vi.spyOn(backend, 'signingSuites').mockResolvedValue(suites)
        } else if (field === 'publicKey') {
          const key = await backend.getPublicKey('signing-key:approval')
          Object.defineProperty(key, 'kid', { get: lazy })
          vi.spyOn(backend, 'getPublicKey').mockResolvedValue(key)
        } else {
          const outcome = { signature: Buffer.alloc(1) }
          Object.defineProperty(outcome, 'signature', { get: lazy })
          vi.spyOn(backend, 'signForKey').mockResolvedValue(outcome)
        }
        const attempt =
          field === 'suite'
            ? vault.createSigningKey('second', 'ML-DSA-87')
            : vault.sign(token, { payload: 'test' })
        const error: unknown = await attempt.catch((e: unknown) => e)
        if (typed) expect(error).toBe(failure)
        else {
          expect(error).toBeInstanceOf(Error)
          expect(String(error)).not.toContain('private detail')
          expect(error instanceof Error && error.cause).toBeUndefined()
        }
        const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
        expect(audit.match(/"outcome":"backend-failed"/g)).toHaveLength(1)
        await fs.rm(storageDir, { recursive: true, force: true })
        await fs.mkdir(storageDir)
      }
    },
  )
  it('preserves a typed signing callback accessor failure', async () => {
    const backend = new FileBackend(storageDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    const failure = new InvalidAlgorithmError('unavailable', 'suite', [])
    Object.defineProperty(backend, 'signForKey', {
      get: () => {
        throw failure
      },
    })
    await expect(vault.sign(token, { payload: 'test' })).rejects.toBe(failure)
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit.match(/"outcome":"backend-failed"/g)).toHaveLength(1)
  })
  it('audits and redacts a signing callback accessor failure after authorization', async () => {
    const backend = new FileBackend(storageDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    Object.defineProperty(backend, 'signForKey', {
      get() {
        throw new Error('private accessor detail')
      },
    })
    const error: unknown = await vault.sign(token, { payload: 'test' }).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(AuthorizationDeniedError)
    expect(String(error)).not.toContain('private accessor detail')
    expect(error instanceof Error && error.cause).toBeUndefined()
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit).toContain('"outcome":"backend-failed"')
  })
  it('audits a detached signature as a backend failure', async () => {
    const backend = new FileBackend(storageDir)
    vi.spyOn(backend, 'signForKey').mockImplementation(() => {
      const signature = Buffer.alloc(16)
      structuredClone(signature.buffer, { transfer: [signature.buffer] })
      return Promise.resolve({ signature })
    })
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    await expect(vault.sign(token, { payload: 'test' })).rejects.toBeInstanceOf(
      AuthorizationDeniedError,
    )
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit).toContain('"outcome":"backend-failed"')
  })

  it('does not expose a backend error to the caller', async () => {
    const backend = new FileBackend(storageDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    vi.spyOn(backend, 'signForKey').mockRejectedValue(new Error('private backend detail'))
    const error: unknown = await vault.sign(token, { payload: 'test' }).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(AuthorizationDeniedError)
    expect(String(error)).not.toContain('private backend detail')
    expect(error instanceof Error && error.cause).toBeUndefined()
  })

  it('returns the audit refusal when recording a backend failure fails', async () => {
    const backend = new FileBackend(storageDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    vi.spyOn(backend, 'signForKey').mockImplementation(async () => {
      const audit = path.join(storageDir, 'keeper-audit-node.jsonl')
      await fs.rm(audit)
      await fs.mkdir(audit)
      throw new Error('private backend detail')
    })
    await expect(vault.sign(token, { payload: 'test' })).rejects.toThrow(
      'audit record was not acknowledged',
    )
  })

  it('audits a suite containing an unpaired surrogate as a refusal', async () => {
    const vault = await createVault()
    await expect(vault.createSigningKey('approval', '\ud800')).rejects.toBeInstanceOf(
      InvalidAlgorithmError,
    )
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit).toContain('"decision":"deny"')
  })
  it.each([undefined, null, 42])(
    'rejects malformed suite %s with the typed error',
    async (suite) => {
      const vault = await createVault()
      // @ts-expect-error Exercise untyped callers.
      await expect(vault.createSigningKey('approval', suite)).rejects.toBeInstanceOf(
        InvalidAlgorithmError,
      )
    },
  )

  it('records and returns a signature when the signer transfers its input', async () => {
    const backend = new FileBackend(storageDir)
    const original = backend.signForKey.bind(backend)
    vi.spyOn(backend, 'signForKey').mockImplementation(async (id, kid, suite, input) => {
      const transferred = structuredClone(input.buffer, { transfer: [input.buffer] })
      return original(id, kid, suite, Buffer.from(transferred))
    })
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    const key = await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    const { result } = await vault.sign(token, { payload: 'transferred' })
    await expect(
      VaultKeeper.verify({ payload: 'transferred', jws: result.jws, publicKey: key.publicKeyPem }),
    ).resolves.toBe(true)
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit).toContain('"outcome":"released"')
  })
  // Switch custody after the keeper has admitted the old fingerprint and loaded
  // its public key. The bound call must refuse to sign with the replacement.
  it('withholds a signature when a key is replaced at the signing call', async () => {
    const file = new FileBackend(storageDir)
    const replacement = new FileBackend(path.join(storageDir, 'replacement'))
    const id = 'signing-key:approval'
    await replacement.generateSigningKey(id, 'ML-DSA-87')
    const sign = vi
      .spyOn(file, 'signForKey')
      .mockImplementation(replacement.signForKey.bind(replacement))
    const vault = await VaultKeeper.init({ skipDoctor: true, backend: file, configDir: storageDir })
    const key = await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    await expect(vault.sign(token, { payload: 'bound request' })).rejects.toBeInstanceOf(
      AuthorizationDeniedError,
    )
    expect(sign).toHaveBeenCalledExactlyOnceWith(id, key.kid, key.algorithm, expect.any(Buffer))
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit).toContain('"outcome":"backend-failed"')
    expect(audit).not.toContain('"outcome":"released"')
  })

  // Presence capabilities are a preflight report. Only the outcome of this
  // signature can supply its evidence.
  it('withholds a valid signature when a capable backend returns no presence evidence', async () => {
    class ProbeOnlyBackend extends FileBackend {
      getCapabilities() {
        return Promise.resolve({
          presencePerUse: true,
          presenceEnforcedOperations: ['sign' as const],
        })
      }
    }
    const backend = new ProbeOnlyBackend(storageDir)
    const sign = vi.spyOn(backend, 'signForKey')
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    await expect(
      vault.sign(token, { payload: 'presence' }, { requirePresencePerUse: true }),
    ).rejects.toBeInstanceOf(NotCapableError)
    expect(sign).toHaveBeenCalledTimes(1)
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit).toContain('"reason":"presence-not-proven"')
    expect(audit).not.toContain('"outcome":"released"')
  })

  it('records fresh presence on the matching release and preserves binary payload bytes', async () => {
    const backend = new MockPresenceBackend()
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    const key = await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    backend.arm('approve', 1)
    const payload = Buffer.from([0, 255, 128, 46])
    const { result } = await vault.sign(token, { payload }, { requirePresencePerUse: true })
    await expect(
      VaultKeeper.verify({ payload, jws: result.jws, publicKey: key.publicKeyPem }),
    ).resolves.toBe(true)
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    const records: unknown[] = audit
      .trim()
      .split('\n')
      .map((line): unknown => JSON.parse(line))
    const admission = records[2]
    const anyString: unknown = expect.any(String)
    const anyNumber: unknown = expect.any(Number)
    expect(admission).toMatchObject({
      outcome: 'decision',
      evidence: null,
      attemptId: anyString,
    })
    expect(records.at(-1)).toMatchObject({
      ...(admission && typeof admission === 'object' ? admission : {}),
      outcome: 'released',
      evidence: {
        mechanism: 'simulated-presence',
        at: anyNumber,
        perApprovalAction: true,
      },
    })
  })

  it('verifies the returned signature before recording release', async () => {
    const backend = new FileBackend(storageDir)
    vi.spyOn(backend, 'signForKey').mockResolvedValue({ signature: Buffer.alloc(4627) })
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    await expect(vault.sign(token, { payload: 'verify before release' })).rejects.toBeInstanceOf(
      AuthorizationDeniedError,
    )
    const audit = await fs.readFile(path.join(storageDir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit).toContain('"outcome":"backend-failed"')
    expect(audit).not.toContain('"outcome":"released"')
  })

  it('requires the fingerprint to identify the exported SPKI before issuing authority', async () => {
    const backend = new FileBackend(storageDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    const enrolled = await vault.createSigningKey('approval', 'ML-DSA-87')
    vi.spyOn(backend, 'getPublicKey').mockResolvedValue({
      ...enrolled,
      kid: 'different-fingerprint',
    })
    await expect(vault.authorizeSigningKey('approval')).rejects.toBeInstanceOf(
      AuthorizationDeniedError,
    )
  })

  it('reports unparseable signing key metadata as invalid key material', async () => {
    const backend = new FileBackend(storageDir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    const enrolled = await vault.createSigningKey('approval', 'ML-DSA-87')
    vi.spyOn(backend, 'getPublicKey').mockResolvedValue({
      ...enrolled,
      publicKeyPem: 'invalid SPKI',
    })
    await expect(vault.authorizeSigningKey('approval')).rejects.toBeInstanceOf(
      InvalidKeyMaterialError,
    )
  })

  it('does not accept a backend that supplies only name-based signing', async () => {
    const file = new FileBackend(storageDir)
    const legacy = {
      type: 'legacy-signer',
      displayName: 'Legacy signer',
      isAvailable: file.isAvailable.bind(file),
      store: file.store.bind(file),
      retrieve: file.retrieve.bind(file),
      delete: file.delete.bind(file),
      exists: file.exists.bind(file),
      generateSigningKey: vi.fn(file.generateSigningKey.bind(file)),
      getPublicKey: file.getPublicKey.bind(file),
      signWithKey: vi.fn(),
    }
    const vault = await VaultKeeper.init({
      skipDoctor: true,
      backend: legacy,
      configDir: storageDir,
    })
    await expect(vault.createSigningKey('approval', 'ML-DSA-87')).rejects.toBeInstanceOf(
      SigningNotSupportedError,
    )
    expect(legacy.generateSigningKey).not.toHaveBeenCalled()
  })

  it('refuses a supported suite when the configured backend does not advertise it', async () => {
    const backend = new FileBackend(storageDir)
    vi.spyOn(backend, 'signingSuites').mockResolvedValue([])
    const generate = vi.spyOn(backend, 'generateSigningKey')
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await expect(vault.createSigningKey('approval', 'ML-DSA-87')).rejects.toMatchObject({
      algorithm: 'ML-DSA-87',
      allowed: [],
    })
    expect(generate).not.toHaveBeenCalled()
  })

  it('refuses enrollment before generation when the decision cannot be recorded', async () => {
    const backend = new FileBackend(storageDir)
    const generate = vi.spyOn(backend, 'generateSigningKey')
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
    await fs.mkdir(path.join(storageDir, 'keeper-audit-node.jsonl'))
    await expect(vault.createSigningKey('approval', 'ML-DSA-87')).rejects.toBeInstanceOf(
      AuthorizationDeniedError,
    )
    expect(generate).not.toHaveBeenCalled()
  })

  it.each(['Ed25519', 'ES256', 'ML-DSA-65'])(
    'refuses unsupported suite %s before enrollment',
    async (algorithm) => {
      const backend = new FileBackend(storageDir)
      const generate = vi.spyOn(backend, 'generateSigningKey')
      const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: storageDir })
      // @ts-expect-error -- Runtime validation also protects untyped SDK callers.
      await expect(vault.createSigningKey('approval', algorithm)).rejects.toBeInstanceOf(
        InvalidAlgorithmError,
      )
      expect(generate).not.toHaveBeenCalled()
    },
  )

  it('full flow: create → export → sign → static verify', async () => {
    const vault = await createVault()
    const created = await vault.createSigningKey('approval', 'ML-DSA-87')
    expect(created.algorithm).toBe('ML-DSA-87')

    const pub = await vault.exportPublicKey('approval')
    expect(pub.publicKeyPem).toContain('-----BEGIN PUBLIC KEY-----')
    expect(pub.kid).toBe(created.kid)

    const payload = 'gate1:abc123:1706000000'
    const token = await vault.authorizeSigningKey('approval')
    const { result } = await vault.sign(token, { payload })

    // Detached compact JWS: <protected>..<signature> with empty payload segment.
    expect(result.jws.split('.')).toHaveLength(3)
    expect(result.jws.split('.')[1]).toBe('')

    await expect(
      VaultKeeper.verify({ payload, jws: result.jws, publicKey: pub.publicKeyPem }),
    ).resolves.toBe(true)
  })

  it("rejects another vault's signing capability before invoking either backend", async () => {
    const otherStorageDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-vault-sign-other-'))
    try {
      const firstBackend = new FileBackend(storageDir)
      const secondBackend = new FileBackend(otherStorageDir)
      const firstVault = await VaultKeeper.init({ skipDoctor: true, backend: firstBackend })
      const secondVault = await VaultKeeper.init({ skipDoctor: true, backend: secondBackend })
      await firstVault.createSigningKey('overlapping', 'ML-DSA-87')
      await secondVault.createSigningKey('overlapping', 'ML-DSA-87')
      const firstPublicKey = await firstVault.exportPublicKey('overlapping')
      const secondPublicKey = await secondVault.exportPublicKey('overlapping')
      expect(firstPublicKey.kid).not.toBe(secondPublicKey.kid)
      const firstToken = await firstVault.authorizeSigningKey('overlapping')
      const secondToken = await secondVault.authorizeSigningKey('overlapping')
      const firstSign = vi.spyOn(firstBackend, 'signForKey')
      const secondSign = vi.spyOn(secondBackend, 'signForKey')
      const presenceProbe = vi.spyOn(backendTypes, 'getBackendCapabilities')
      const denial = new AuthorizationDeniedError(
        'Capability token was issued by another vault instance',
      )
      const attempts = await Promise.allSettled([
        secondVault.sign(firstToken, { payload: 'wrong vault' }),
        firstVault.sign(secondToken, { payload: 'wrong vault' }, { requirePresencePerUse: true }),
      ])
      for (const attempt of attempts) {
        expect(attempt).toMatchObject({ status: 'rejected', reason: denial })
        if (attempt.status === 'rejected') {
          expect(attempt.reason).toBeInstanceOf(AuthorizationDeniedError)
        }
      }
      expect(firstSign).not.toHaveBeenCalled()
      expect(secondSign).not.toHaveBeenCalled()
      expect(presenceProbe).not.toHaveBeenCalled()

      const payload = 'right vault'
      for (const { vault, token, publicKey } of [
        { vault: firstVault, token: firstToken, publicKey: firstPublicKey },
        { vault: secondVault, token: secondToken, publicKey: secondPublicKey },
      ]) {
        const { result } = await vault.sign(token, { payload })
        expect(decodeProtectedHeader(result.jws).kid).toBe(publicKey.kid)
        await expect(
          VaultKeeper.verify({ payload, jws: result.jws, publicKey: publicKey.publicKeyPem }),
        ).resolves.toBe(true)
      }
      expect(firstSign).toHaveBeenCalledExactlyOnceWith(
        'signing-key:overlapping',
        firstPublicKey.kid,
        firstPublicKey.algorithm,
        expect.any(Uint8Array),
      )
      expect(secondSign).toHaveBeenCalledExactlyOnceWith(
        'signing-key:overlapping',
        secondPublicKey.kid,
        secondPublicKey.algorithm,
        expect.any(Uint8Array),
      )
    } finally {
      await fs.rm(otherStorageDir, { recursive: true, force: true })
    }
  })

  it('rejects a foreign signing capability before resolving an unopened backend', async () => {
    const issuer = await createVault()
    await issuer.createSigningKey('approval', 'ML-DSA-87')
    const token = await issuer.authorizeSigningKey('approval')
    const receiver = await VaultKeeper.init({
      skipDoctor: true,
      config: {
        version: 1,
        backends: [{ type: 'file', enabled: true, path: storageDir }],
        keyRotation: { gracePeriodDays: 7 },
        defaults: { ttlMinutes: 60, trustTier: 3 },
      },
    })
    const createBackend = vi.spyOn(BackendRegistry, 'create')

    await expect(receiver.sign(token, { payload: 'wrong vault' })).rejects.toThrow(
      new AuthorizationDeniedError('Capability token was issued by another vault instance'),
    )
    expect(createBackend).not.toHaveBeenCalled()
  })

  it('verify rejects a tampered payload (returns false)', async () => {
    const vault = await createVault()
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const pub = await vault.exportPublicKey('approval')
    const token = await vault.authorizeSigningKey('approval')
    const { result } = await vault.sign(token, { payload: 'original' })

    await expect(
      VaultKeeper.verify({ payload: 'tampered', jws: result.jws, publicKey: pub.publicKeyPem }),
    ).resolves.toBe(false)
  })

  // AC5: third-party verifiability — a generic JOSE flattenedVerify path that
  // does not use vaultkeeper's own verify implementation accepts the signature.
  it('sign output verifies with a generic JOSE library path', async () => {
    const vault = await createVault()
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const pub = await vault.exportPublicKey('approval')
    const token = await vault.authorizeSigningKey('approval')
    const payload = Buffer.from('third-party', 'utf8')
    const { result } = await vault.sign(token, { payload })

    const [protectedB64, , signature] = result.jws.split('.')
    const verified = await flattenedVerify(
      { protected: protectedB64 ?? '', payload, signature: signature ?? '' },
      crypto.createPublicKey(pub.publicKeyPem),
    )
    expect(Buffer.from(verified.payload).toString('utf8')).toBe('third-party')
  })

  // AC3: the signing capability token carries no key material — only kid,
  // backendRef, and the keyType discriminator.
  it('signing token claims contain no key material', async () => {
    const vault = await createVault()
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const mintToken = vi.spyOn(session, 'createSigningCapabilityToken')
    const token = await vault.authorizeSigningKey('approval')
    const owner = mintToken.mock.lastCall?.[1]
    const claims = owner === undefined ? undefined : session.validateCapabilityToken(token, owner)
    const { kid } = await vault.exportPublicKey('approval')
    expect(claims).toStrictEqual({
      algorithm: 'ML-DSA-87',
      backendRef: 'signing-key:approval',
      keyType: 'signing-key',
      kid,
    })
  })

  // Defense in depth: a signing-key token must be rejected by every
  // secret-access path.
  it('getSecret/fetch/exec reject a signing-key token', async () => {
    const vault = await createVault()
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')

    expect(() => vault.getSecret(token)).toThrow(AuthorizationDeniedError)
    await expect(vault.fetch(token, { url: 'https://example.com' })).rejects.toBeInstanceOf(
      AuthorizationDeniedError,
    )
    await expect(vault.exec(token, { command: 'echo' })).rejects.toBeInstanceOf(
      AuthorizationDeniedError,
    )
  })

  it('returns vaultResponse with keyStatus current', async () => {
    const vault = await createVault()
    await vault.createSigningKey('approval', 'ML-DSA-87')
    const token = await vault.authorizeSigningKey('approval')
    const { vaultResponse } = await vault.sign(token, { payload: 'x' })
    expect(vaultResponse.keyStatus).toBe('current')
  })
})
