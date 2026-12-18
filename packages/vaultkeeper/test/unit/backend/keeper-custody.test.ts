import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { useKeeperCustody } from '../../../src/backend/keeper-custody.js'
import { VaultError } from '../../../src/errors.js'

describe('useKeeperCustody', () => {
  it('reports an unreadable backend identity as a VaultError (regression)', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'vk-custody-'))
    const backend = {
      get type(): string {
        throw new TypeError('unreadable')
      },
      displayName: 'broken',
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(''),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(false),
    }
    try {
      await expect(
        useKeeperCustody(backend, directory, (custody) => custody.exists('name')),
      ).rejects.toBeInstanceOf(VaultError)
    } finally {
      await rm(directory, { recursive: true, force: true })
    }
  })
})
