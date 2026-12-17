import { describe, it, expect, vi } from 'vitest'
import * as crypto from 'node:crypto'
import {
  encryptGcm,
  decryptGcm,
  encryptEntry,
  decryptEntry,
  entryIdFromPath,
  isGcmEnvelope,
} from '../../../src/util/at-rest.js'
import { DecryptionError } from '../../../src/errors.js'

const KEY = crypto.randomBytes(32)

/** Observe native decipher output without replacing the cryptographic operation. */
function spyOnDecipherUpdates() {
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.alloc(12))
  const prototype = Reflect.getPrototypeOf(decipher)
  if (prototype === null || !('update' in prototype) || prototype.update !== decipher.update) {
    return expect.unreachable('Expected the native decipher update method on its prototype')
  }
  return vi.spyOn(prototype, 'update')
}

describe('encryptGcm / decryptGcm', () => {
  it('rejects authenticated non-UTF-8 plaintext', () => {
    const iv = Buffer.alloc(12)
    const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv)
    const ciphertext = Buffer.concat([cipher.update(Buffer.from([0xff])), cipher.final()])
    const envelope = [iv, cipher.getAuthTag(), ciphertext]
      .map((part) => part.toString('base64'))
      .join(':')
    expect(() => decryptGcm(KEY, envelope)).toThrow(/UTF-8.*binary/i)
  })

  it('round-trips plaintext through encrypt then decrypt', () => {
    const encrypted = encryptGcm(KEY, 'hunter2')
    expect(decryptGcm(KEY, encrypted, '/entries/a.enc')).toBe('hunter2')
  })

  it('zeroes both the decipher output and the buffer converted to a string', () => {
    const plaintext = 'plaintext-zeroize-sentinel'
    const encrypted = encryptGcm(KEY, plaintext)
    const update = spyOnDecipherUpdates()
    const toString = vi.spyOn(Buffer.prototype, 'toString')

    try {
      const retrieved = decryptGcm(KEY, encrypted, '/entries/a.enc')
      // Observe the actual buffers so an omitted wipe cannot escape the assertion.
      const converted = toString.mock.contexts.find(
        (_buffer, index) => toString.mock.results.at(index)?.value === plaintext,
      )
      const cleared = Buffer.alloc(plaintext.length)
      expect(retrieved).toBe(plaintext)
      expect(update.mock.results).toEqual([{ type: 'return', value: cleared }])
      expect(converted).toEqual(cleared)
    } finally {
      toString.mockRestore()
      update.mockRestore()
    }
  })

  // Regression: issue #127 — a malformed envelope (wrong number of
  // colon-separated parts) previously threw a plain `Error`, breaking
  // instanceof-based handling. It must now throw a typed DecryptionError
  // naming the entry's path.
  it('throws a typed DecryptionError naming the path for a malformed envelope', () => {
    try {
      decryptGcm(KEY, 'only:two', '/entries/corrupt.enc')
      expect.unreachable('decryptGcm should have thrown for a malformed envelope')
    } catch (err) {
      if (!(err instanceof DecryptionError)) {
        throw err
      }
      expect(err.path).toBe('/entries/corrupt.enc')
      expect(err.message).toContain('iv:authTag:ciphertext')
    }
  })

  it('defaults path to an empty string when the caller has none to give', () => {
    try {
      decryptGcm(KEY, 'only:two')
      expect.unreachable('decryptGcm should have thrown for a malformed envelope')
    } catch (err) {
      if (!(err instanceof DecryptionError)) {
        throw err
      }
      expect(err.path).toBe('')
    }
  })

  it('zeroes the decipher output and throws a typed DecryptionError for a tampered auth tag', () => {
    const plaintext = 'plaintext-with-tampered-tag'
    const [iv, tag, ciphertext] = encryptGcm(KEY, plaintext).split(':')
    // Changing only the tag lets the real decipher produce plaintext before final rejects it.
    const tagBytes = Buffer.from(tag ?? '', 'base64')
    tagBytes[0] = (tagBytes[0] ?? 0) ^ 0xff
    const tampered = [iv, tagBytes.toString('base64'), ciphertext].join(':')
    const update = spyOnDecipherUpdates()

    try {
      let caught: unknown
      try {
        decryptGcm(KEY, tampered, '/entries/a.enc')
      } catch (err) {
        caught = err
      }
      expect(caught).toBeInstanceOf(DecryptionError)
      if (caught instanceof DecryptionError) {
        expect(caught.path).toBe('/entries/a.enc')
      }
      expect(update.mock.results).toEqual([
        { type: 'return', value: Buffer.alloc(plaintext.length) },
      ])
    } finally {
      update.mockRestore()
    }
  })
})

describe('encryptEntry / decryptEntry', () => {
  it('rejects invalid UTF-8 in an authenticated ID-bound entry and preserves a BOM', () => {
    const iv = Buffer.alloc(12)
    const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv)
    cipher.setAAD(Buffer.from('vaultkeeper:file-entry:v2\0id'))
    const ciphertext = Buffer.concat([cipher.update(Buffer.from([0x61, 0xff])), cipher.final()])
    const envelope = [
      'v2',
      ...[iv, cipher.getAuthTag(), ciphertext].map((part) => part.toString('base64')),
    ].join(':')
    expect(() => decryptEntry(KEY, 'id', envelope)).toThrow(/UTF-8.*binary/i)
    expect(decryptEntry(KEY, 'id', encryptEntry(KEY, 'id', '\ufeffvalue'))).toBe('\ufeffvalue')
  })
  it('round-trips under the id it was sealed for', () => {
    const encrypted = encryptEntry(KEY, 'alpha', 'hunter2')
    expect(encrypted.startsWith('v2:')).toBe(true)
    expect(isGcmEnvelope(encrypted)).toBe(true)
    expect(decryptEntry(KEY, 'alpha', encrypted, '/entries/a.enc')).toBe('hunter2')
  })

  it('does not open under another id', () => {
    const encrypted = encryptEntry(KEY, 'alpha', 'hunter2')
    expect(() => decryptEntry(KEY, 'beta', encrypted)).toThrow(DecryptionError)
  })

  it('refuses an older envelope with a migrate instruction', () => {
    const legacy = encryptGcm(KEY, 'hunter2')
    expect(() => decryptEntry(KEY, 'alpha', legacy)).toThrow('vaultkeeper migrate')
  })

  it('rejects a v2 envelope that is not exactly four strict parts', () => {
    const encrypted = encryptEntry(KEY, 'alpha', 'x')
    const [, , tag = '', ct = ''] = encrypted.split(':')
    expect(() => decryptEntry(KEY, 'alpha', `v2:${tag}:${ct}`)).toThrow(DecryptionError)
    expect(() => decryptEntry(KEY, 'alpha', `v2:AA==:${tag}:${ct}`)).toThrow(DecryptionError)
  })

  it('derives the id from an entry path', () => {
    const hex = Buffer.from('alpha', 'utf8').toString('hex')
    expect(entryIdFromPath(`/store/${hex}.enc`)).toBe('alpha')
    expect(entryIdFromPath('/store/.key')).toBeUndefined()
  })
})
