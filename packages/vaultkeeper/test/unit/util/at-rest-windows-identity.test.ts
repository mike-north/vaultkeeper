/**
 * Windows has no `O_NOFOLLOW`, so `readRegularFile` pins the file `lstat`
 * inspected by identity and refuses a handle that opened something else.
 * These tests model the Windows code path on any host by reporting
 * `process.platform` as `win32` and swapping the entry between `lstat` and
 * `open`.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as fs from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'

/** Runs once, right after the next `lstat` of the target path resolves. */
const afterLstat = vi.hoisted(() => {
  const hook: { target: string; run: (() => Promise<void>) | undefined } = {
    target: '',
    run: undefined,
  }
  return hook
})

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>()
  const lstat: typeof actual.lstat = async (...args: Parameters<typeof actual.lstat>) => {
    const result = await actual.lstat(...args)
    const run = afterLstat.run
    if (run !== undefined && args[0] === afterLstat.target) {
      afterLstat.run = undefined
      await run()
    }
    return result
  }
  return { ...actual, lstat }
})

import { readRegularFile } from '../../../src/util/at-rest.js'
import { FilesystemError } from '../../../src/errors.js'

const platform = Object.getOwnPropertyDescriptor(process, 'platform')

describe('readRegularFile on Windows', () => {
  let dir: string

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vk-win-identity-'))
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true })
  })

  afterEach(async () => {
    if (platform !== undefined) Object.defineProperty(process, 'platform', platform)
    afterLstat.run = undefined
    await fs.rm(dir, { recursive: true, force: true })
  })

  it('reads a regular file whose identity is unchanged', async () => {
    const entry = path.join(dir, 'entry.enc')
    await fs.writeFile(entry, 'entry-bytes')
    await expect(readRegularFile(entry, 'secret file')).resolves.toEqual(Buffer.from('entry-bytes'))
  })

  it('refuses a file swapped in between lstat and open', async () => {
    const entry = path.join(dir, 'entry.enc')
    const other = path.join(dir, 'wrapping-key')
    await fs.writeFile(entry, 'entry-bytes')
    await fs.writeFile(other, 'other-key-bytes')
    afterLstat.target = entry
    // Stands in for a link to `other` that Windows would follow on open.
    afterLstat.run = () => fs.rename(other, entry)

    const read = readRegularFile(entry, 'secret file')
    const error = await read.catch((err: unknown) => err)
    expect(error).toBeInstanceOf(FilesystemError)
    expect(error instanceof Error ? error.message : '').toContain('not a regular file')
  })
})
