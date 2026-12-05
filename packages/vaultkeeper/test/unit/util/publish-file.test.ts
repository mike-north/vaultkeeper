import { describe, expect, it } from 'vitest'
import { fsyncUnsupported } from '../../../src/util/publish-file.js'

/** A Node system error carrying `code`. */
function systemError(code: string): Error {
  return Object.assign(new Error(code), { code })
}

describe('fsyncUnsupported', () => {
  it('tolerates filesystems and the permission model that reject fsync', () => {
    for (const code of ['EINVAL', 'ENOSYS', 'ENOTSUP', 'EOPNOTSUPP', 'ERR_ACCESS_DENIED']) {
      expect(fsyncUnsupported(systemError(code), false)).toBe(true)
      expect(fsyncUnsupported(systemError(code), true)).toBe(true)
    }
  })

  it('tolerates EISDIR only on Windows, where libuv reports ERROR_INVALID_FUNCTION as it', () => {
    expect(fsyncUnsupported(systemError('EISDIR'), true)).toBe(true)
    expect(fsyncUnsupported(systemError('EISDIR'), false)).toBe(false)
  })

  it('propagates real write failures', () => {
    for (const code of ['EIO', 'ENOSPC', 'EDQUOT', 'EBADF', 'EPERM']) {
      expect(fsyncUnsupported(systemError(code), true)).toBe(false)
      expect(fsyncUnsupported(systemError(code), false)).toBe(false)
    }
    expect(fsyncUnsupported(new Error('no code'), true)).toBe(false)
  })
})
