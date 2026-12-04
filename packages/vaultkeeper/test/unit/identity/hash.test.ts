import { describe, it, expect } from 'vitest'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { hashExecutable } from '../../../src/identity/hash.js'
import { FilesystemError } from '../../../src/errors.js'

async function withTempFile(
  content: string,
  fn: (filePath: string) => Promise<void>,
): Promise<void> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vaultkeeper-hash-'))
  const filePath = path.join(dir, 'test-binary')
  try {
    await fs.writeFile(filePath, content, 'utf8')
    await fn(filePath)
  } finally {
    await fs.rm(dir, { recursive: true })
  }
}

describe('hashExecutable', () => {
  it('produces a 96-character hex string for a non-empty file', async () => {
    await withTempFile('hello world', async (filePath) => {
      const result = await hashExecutable(filePath)
      expect(result).toMatch(/^[0-9a-f]{96}$/)
    })
  })

  it('produces the same hash when called twice on the same content', async () => {
    await withTempFile('consistent content', async (filePath) => {
      const first = await hashExecutable(filePath)
      const second = await hashExecutable(filePath)
      expect(first).toBe(second)
    })
  })

  it('produces different hashes for different file contents', async () => {
    await withTempFile('content A', async (fileA) => {
      const hashA = await hashExecutable(fileA)
      await withTempFile('content B', async (fileB) => {
        const hashB = await hashExecutable(fileB)
        expect(hashA).not.toBe(hashB)
      })
    })
  })

  it('produces a valid hash for an empty file', async () => {
    await withTempFile('', async (filePath) => {
      const result = await hashExecutable(filePath)
      // SHA-384 of empty input is well-known
      expect(result).toBe('38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b')
    })
  })

  it('produces consistent hash for binary-like content', async () => {
    const binaryContent = Buffer.from([0x00, 0x01, 0x7f, 0xff, 0xfe]).toString('binary')
    await withTempFile(binaryContent, async (filePath) => {
      const first = await hashExecutable(filePath)
      const second = await hashExecutable(filePath)
      expect(first).toBe(second)
      expect(first).toMatch(/^[0-9a-f]{96}$/)
    })
  })

  it('rejects with an error for a non-existent file', async () => {
    await expect(hashExecutable('/does/not/exist/at/all.bin')).rejects.toThrow()
  })

  // Regression: issue #133 — the read-stream error path throws a typed
  // FilesystemError; the errno code and the original stream error must
  // survive as `code`/`cause` (not just as text embedded in the message).
  it('rejects with a typed FilesystemError carrying the ENOENT code and cause for a non-existent file', async () => {
    let caught: unknown
    try {
      await hashExecutable('/does/not/exist/at/all.bin')
    } catch (err) {
      caught = err
    }

    expect(caught).toBeInstanceOf(FilesystemError)
    if (caught instanceof FilesystemError) {
      expect(caught.path).toBe('/does/not/exist/at/all.bin')
      expect(caught.permission).toBe('read')
      expect(caught.code).toBe('ENOENT')
      expect(caught.cause).toBeInstanceOf(Error)
    }
  })
})
