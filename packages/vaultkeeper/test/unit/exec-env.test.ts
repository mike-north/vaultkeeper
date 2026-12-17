import { afterEach, describe, expect, it, vi } from 'vitest'
import { execCommandFull } from '../../src/util/exec.js'

describe('execCommandFull environment', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
  })

  it('does not pass the store passphrase to the child', async () => {
    vi.stubEnv('VAULTKEEPER_PASSPHRASE', 'hunter2')
    const result = await execCommandFull(process.execPath, [
      '-e',
      'process.stdout.write(String(process.env.VAULTKEEPER_PASSPHRASE))',
    ])
    expect(result.stdout).toBe('undefined')
  })
})
