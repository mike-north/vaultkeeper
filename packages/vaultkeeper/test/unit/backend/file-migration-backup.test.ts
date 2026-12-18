import * as fs from 'node:fs/promises'
import { describe, expect, it, vi } from 'vitest'
import { removeMigrationBackup } from '../../../src/backend/file-migration.js'

vi.mock('node:fs/promises', () => ({ lstat: vi.fn(), unlink: vi.fn() }))

describe('removeMigrationBackup', () => {
  it('keeps a recovery copy whose links cannot be counted', async () => {
    vi.mocked(fs.lstat).mockRejectedValue(
      Object.assign(new Error('access denied'), { code: 'EACCES' }),
    )
    await expect(removeMigrationBackup('/store/.backup-v1/61.enc')).rejects.toThrow('access denied')
    expect(fs.unlink).not.toHaveBeenCalled()
  })
})
