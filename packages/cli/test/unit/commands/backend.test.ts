/** Capability enumeration keeps backend probe failures distinct from keeper audit refusals. */
import { mkdtemp, rm, mkdir } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'
import { AuthorizationDeniedError, BackendRegistry } from 'vaultkeeper'
import { backendCommand } from '../../../src/commands/backend.js'

afterEach(() => vi.restoreAllMocks())

it('renders a safe default when a backend denies its own capability probe', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-cli-capabilities-'))
  try {
    vi.spyOn(BackendRegistry, 'getTypes').mockReturnValue(['custom'])
    vi.spyOn(BackendRegistry, 'create').mockReturnValue({
      type: 'custom',
      displayName: 'Custom',
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(''),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
      getCapabilities: () => Promise.reject(new AuthorizationDeniedError('backend denied')),
    })
    let output = ''
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      output += String(chunk)
      return true
    })
    expect(await backendCommand(['capabilities', '--json'], dir)).toBe(0)
    expect(JSON.parse(output)).toEqual([
      { type: 'custom', displayName: 'Custom', presencePerUse: false },
    ])
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

it('fails when the keeper cannot record a capability probe', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vk-cli-capabilities-'))
  try {
    await mkdir(join(dir, 'keeper-audit-node.jsonl'))
    vi.spyOn(BackendRegistry, 'getTypes').mockReturnValue(['custom'])
    const probe = vi.fn(() => Promise.resolve({ presencePerUse: true }))
    vi.spyOn(BackendRegistry, 'create').mockReturnValue({
      type: 'custom',
      displayName: 'Custom',
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(''),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
      getCapabilities: probe,
    })
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true)
    expect(await backendCommand(['capabilities', '--json'], dir)).toBe(1)
    expect(probe).not.toHaveBeenCalled()
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
