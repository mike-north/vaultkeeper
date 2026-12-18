/** Capability accessors are part of the audited host capability probe. */
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { VaultKeeper } from '../../src/index.js'
import { FileBackend } from '../../src/backend/file-backend.js'
import { BackendLockedError, NotCapableError } from '../../src/errors.js'

it.each(['setup', 'sign'] as const)(
  '%s preserves typed capability getter failures and redacts foreign ones',
  async (entry) => {
    for (const field of ['presencePerUse', 'presenceEnforcedOperations', 'extension'] as const) {
      for (const typed of [true, false]) {
        const dir = await mkdtemp(join(tmpdir(), 'vk-cap-getter-'))
        try {
          const backend = new FileBackend(dir)
          const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
          if (entry === 'sign') await vault.createSigningKey('approval', 'ML-DSA-87')
          const token = entry === 'sign' ? await vault.authorizeSigningKey('approval') : undefined
          const failure = typed
            ? new BackendLockedError('unlock', true)
            : new Error('private detail')
          const capabilities = {
            presencePerUse: true,
            presenceEnforcedOperations: ['read', 'sign'],
          }
          Object.defineProperty(capabilities, field, {
            enumerable: true,
            get: () => {
              throw failure
            },
          })
          Object.defineProperty(backend, 'getCapabilities', {
            value: () => Promise.resolve(capabilities),
          })
          const run =
            entry === 'setup'
              ? vault.setup('secret', { skipTrust: true, requirePresencePerUse: true })
              : token === undefined
                ? Promise.reject(new Error('Expected signing token'))
                : vault.sign(token, { payload: 'test' }, { requirePresencePerUse: true })
          const error: unknown = await run.catch((e: unknown) => e)
          if (typed) expect(error).toBe(failure)
          else {
            expect(error).toBeInstanceOf(Error)
            expect(String(error)).not.toContain('private detail')
            expect(error instanceof Error && error.cause).toBeUndefined()
          }
          const audit = await readFile(join(dir, 'keeper-audit-node.jsonl'), 'utf8')
          if (entry === 'sign') expect(audit.match(/"outcome":"backend-failed"/g)).toHaveLength(1)
          else expect(audit.trim().split('\n')).toHaveLength(1)
          expect(audit).not.toContain('private detail')
        } finally {
          await rm(dir, { recursive: true, force: true })
        }
      }
    }
  },
  30000,
)

it('retains extension capabilities in the public report', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-cap-extension-'))
  try {
    const backend = new FileBackend(dir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    Object.defineProperty(backend, 'getCapabilities', {
      value: () => Promise.resolve({ presencePerUse: false, extension: { values: [1, 2] } }),
    })
    expect(await vault.getActiveBackendCapabilities()).toMatchObject({
      extension: { values: [1, 2] },
    })
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

it('refuses a non-array presence scope', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-cap-scope-'))
  try {
    const backend = new FileBackend(dir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    Object.defineProperty(backend, 'getCapabilities', {
      value: () =>
        Promise.resolve({ presencePerUse: true, presenceEnforcedOperations: new Set(['store']) }),
    })
    await expect(
      vault.setup('secret', { skipTrust: true, requirePresencePerUse: true }),
    ).rejects.toThrow()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

/**
 * Regression: structuredClone dropped accessor-defined capability fields, so a
 * narrowed presence scope read as omitted ("every operation enforced") and a
 * presence-required store or delete on a read-only-presence backend succeeded.
 */
it('keeps a prototype-getter presence scope so uncovered operations are refused', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-cap-proto-'))
  try {
    const backend = new FileBackend(dir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    class ReadOnlyPresence {
      readonly presencePerUse = true
      get presenceEnforcedOperations() {
        return ['read']
      }
    }
    Object.defineProperty(backend, 'getCapabilities', {
      value: () => Promise.resolve(new ReadOnlyPresence()),
    })
    await expect(vault.store('s', 'v', { requirePresencePerUse: true })).rejects.toBeInstanceOf(
      NotCapableError,
    )
    await expect(vault.delete('s', { requirePresencePerUse: true })).rejects.toBeInstanceOf(
      NotCapableError,
    )
    expect(await vault.getActiveBackendCapabilities()).toMatchObject({
      presencePerUse: true,
      presenceEnforcedOperations: ['read'],
    })
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}, 30000)

/** Regression: a one-shot accessor must not be read twice while snapshotting a report. */
it('reads each capability accessor exactly once', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-cap-once-'))
  try {
    const backend = new FileBackend(dir)
    const vault = await VaultKeeper.init({ skipDoctor: true, backend, configDir: dir })
    let reads = 0
    const report = {
      get presencePerUse() {
        reads += 1
        if (reads > 1) throw new Error('private detail')
        return true
      },
    }
    Object.defineProperty(backend, 'getCapabilities', { value: () => Promise.resolve(report) })
    expect(await vault.getActiveBackendCapabilities()).toMatchObject({ presencePerUse: true })
    expect(reads).toBe(1)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}, 30000)
