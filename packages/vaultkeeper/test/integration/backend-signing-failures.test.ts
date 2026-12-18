/** Signing custody preserves SDK failures without exposing foreign backend details. */
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it, vi } from 'vitest'
import { VaultKeeper } from '../../src/index.js'
import { FileBackend } from '../../src/backend/file-backend.js'
import {
  BackendLockedError,
  DeviceNotPresentError,
  PluginNotFoundError,
  InvalidAlgorithmError,
  SigningKeyNotFoundError,
  SigningKeyAlreadyExistsError,
  VaultError,
  AuthorizationDeniedError,
} from '../../src/errors.js'

const failures = [
  new SigningKeyNotFoundError('missing', 'approval'),
  new SigningKeyAlreadyExistsError('exists', 'approval'),
  new BackendLockedError('unlock', true),
  new DeviceNotPresentError('connect', 123),
  new PluginNotFoundError('install', 'plugin', 'https://example.com'),
  new InvalidAlgorithmError('invalid', 'bad', ['ML-DSA-87']),
  new VaultError('other'),
  new Error('SECRET-HOST-DETAIL'),
]

it.each(['lookalike', 'throwing proxy'] as const)('redacts a %s signing failure', async (kind) => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-sign-hostile-'))
  try {
    const backend = new FileBackend(dir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    const failure: unknown =
      kind === 'lookalike'
        ? Object.create(SigningKeyNotFoundError.prototype, { message: { value: 'SECRET-S1' } })
        : new Proxy(
            {},
            {
              getPrototypeOf() {
                throw Object.assign(new VaultError('SECRET-S2'), { cause: new Error('private') })
              },
            },
          )
    vi.spyOn(backend, 'generateSigningKey').mockRejectedValue(failure)
    const error: unknown = await vault.createSigningKey('key', 'ML-DSA-87').catch((e: unknown) => e)
    expect(String(error)).not.toMatch(/SECRET-S[12]/)
    if (!(error instanceof Error)) throw new Error('Expected a redacted failure')
    expect(error.cause).toBeUndefined()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

it.each(['create', 'export', 'authorize', 'sign'] as const)(
  '%s preserves typed failures and redacts foreign failures',
  async (entry) => {
    for (const failure of failures) {
      const dir = await mkdtemp(join(tmpdir(), 'vk-sign-failure-'))
      try {
        const backend = new FileBackend(dir)
        const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
        if (entry !== 'create') await vault.createSigningKey('approval', 'ML-DSA-87')
        const token = entry === 'sign' ? await vault.authorizeSigningKey('approval') : undefined
        if (entry === 'create') vi.spyOn(backend, 'generateSigningKey').mockRejectedValue(failure)
        else if (entry === 'sign') vi.spyOn(backend, 'signForKey').mockRejectedValue(failure)
        else vi.spyOn(backend, 'getPublicKey').mockRejectedValue(failure)
        const run =
          entry === 'create'
            ? vault.createSigningKey('other', 'ML-DSA-87')
            : entry === 'export'
              ? vault.exportPublicKey('approval')
              : entry === 'authorize'
                ? vault.authorizeSigningKey('approval')
                : token === undefined
                  ? Promise.reject(new Error('Expected signing token'))
                  : vault.sign(token, { payload: 'test' })
        const error: unknown = await run.catch((e: unknown) => e)
        if (failure instanceof VaultError) expect(error).toBe(failure)
        else {
          expect(error).toBeInstanceOf(AuthorizationDeniedError)
          expect(String(error)).not.toContain('SECRET-HOST-DETAIL')
          expect(error instanceof Error && error.cause).toBeUndefined()
        }
        const audit = await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8')
        expect(audit.match(/"outcome":"backend-failed"/g)).toHaveLength(1)
        expect(audit).not.toContain('SECRET-HOST-DETAIL')
        expect(audit).not.toContain('"outcome":"released"')
      } finally {
        await rm(dir, { recursive: true, force: true })
      }
    }
  },
  30000,
)
