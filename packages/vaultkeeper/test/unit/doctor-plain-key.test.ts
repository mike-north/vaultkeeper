import { afterEach, describe, expect, it, vi } from 'vitest'
import { runDoctor } from '../../src/doctor/index.js'

describe('runDoctor plain-key warning', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
  })

  it('flags development plain-key mode', async () => {
    vi.stubEnv('VAULTKEEPER_DEV_PLAIN_KEY', '1')
    const result = await runDoctor()
    expect(result.warnings.some((w) => w.includes('plain store key files are allowed'))).toBe(true)
  })

  it('stays quiet when plain keys are not allowed', async () => {
    vi.stubEnv('VAULTKEEPER_DEV_PLAIN_KEY', '')
    const result = await runDoctor()
    expect(result.warnings.some((w) => w.includes('plain store key files'))).toBe(false)
  })
})
