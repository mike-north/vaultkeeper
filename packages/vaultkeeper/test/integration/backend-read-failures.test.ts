/** Backend failures retain their SDK identity while foreign details stay private. */
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { VaultKeeper } from '../../src/index.js'
import {
  BackendLockedError,
  DeviceNotPresentError,
  FilesystemError,
  PluginNotFoundError,
  SecretNotFoundError,
  SigningKeyNotFoundError,
  VaultError,
} from '../../src/errors.js'
import { MockPresenceBackend } from '../helpers/presence-backend.js'

it.each([
  new BackendLockedError('unlock', true),
  new DeviceNotPresentError('connect', 123),
  new PluginNotFoundError('install', 'plugin', 'https://example.com'),
  new SecretNotFoundError('missing'),
  new FilesystemError(
    'Could not read the secret file',
    '/vault/entry',
    'read',
    Object.assign(new Error('Node filesystem error'), { code: 'EACCES' }),
  ),
])('preserves the backend read error $name and its fields', async (failure) => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-read-failure-'))
  try {
    const backend = new MockPresenceBackend({ presencePerUse: true })
    backend.retrieve = () => Promise.reject(failure)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    await expect(vault.setup('secret', { skipTrust: true })).rejects.toBe(failure)
    const audit = await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit.match(/"outcome":"backend-failed"/g)).toHaveLength(1)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

it.each(['lookalike', 'throwing proxy'] as const)('redacts a %s backend failure', async (kind) => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-read-hostile-'))
  try {
    const backend = new MockPresenceBackend({ presencePerUse: true })
    const failure: unknown =
      kind === 'lookalike'
        ? Object.create(SigningKeyNotFoundError.prototype, { message: { value: 'SECRET-S1' } })
        : new Proxy(
            {},
            {
              getPrototypeOf() {
                throw new VaultError('SECRET-S2')
              },
            },
          )
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- An untyped backend may reject with a hostile non-Error value.
    backend.retrieve = () => Promise.reject(failure)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    const error: unknown = await vault.setup('secret', { skipTrust: true }).catch((e: unknown) => e)
    expect(String(error)).not.toMatch(/SECRET-S[12]/)
    if (!(error instanceof Error)) throw new Error('Expected a redacted failure')
    expect(error.cause).toBeUndefined()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

it('preserves a typed scoped capability failure', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-probe-failure-'))
  try {
    const backend = new MockPresenceBackend({ presencePerUse: true })
    const failure = new BackendLockedError('unlock', true)
    backend.getCapabilities = () => Promise.reject(failure)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    await expect(
      vault.setup('secret', { skipTrust: true, requirePresencePerUse: true }),
    ).rejects.toBe(failure)
    const audit = await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit.trim().split('\n')).toHaveLength(1)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

it('redacts foreign read errors from the caller and audit', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-read-private-'))
  try {
    const backend = new MockPresenceBackend({ presencePerUse: true })
    backend.retrieve = () => Promise.reject(new Error('SECRET-HOST-DETAIL'))
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    const error: unknown = await vault.setup('secret', { skipTrust: true }).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(Error)
    expect(String(error)).not.toContain('SECRET-HOST-DETAIL')
    if (!(error instanceof Error)) throw new Error('Expected a typed failure')
    expect(error.cause).toBeUndefined()
    const audit = await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8')
    expect(audit.match(/"outcome":"backend-failed"/g)).toHaveLength(1)
    expect(audit).not.toContain('SECRET-HOST-DETAIL')
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
