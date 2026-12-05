import { Buffer } from 'node:buffer'
import { describe, expect, it } from 'vitest'
import { createMetadataRedactor } from '../../../src/access/response-redaction.js'

/** Ordinary metadata that must survive any secret whose prefix it shares. */
const ORDINARY = [
  'keep-alive',
  'timeout=5',
  'OK',
  '*',
  'https://example.com',
  'abcdefghij',
  'Mozilla/5.0',
]

describe('createMetadataRedactor', () => {
  it.each(['k/abcdefghij1234', 'P@ss', 'ab#cdefghijkl', 'q?OKAY-secret', 'user@host/x?y#z'])(
    'never redacts part of the secret %j or ordinary text',
    (secret) => {
      const redactor = createMetadataRedactor([secret])
      for (const text of ORDINARY) {
        expect(redactor.redact(text)).toBe(text)
      }
      expect(redactor.redact('Connection: keep-alive')).toBe('Connection: keep-alive')
      expect(redactor.matchesName('keep-alive')).toBe(false)
      expect(redactor.matchesName('access-control-allow-origin')).toBe(false)
      expect(redactor.redact(`a ${secret} b`)).toBe('a [REDACTED] b')
      expect(redactor.redact(`a ${encodeURIComponent(secret)} b`)).toBe('a [REDACTED] b')
    },
  )

  it('matches base64 case-sensitively and percent escapes in either hex case', () => {
    const secret = 'Synthetic+Value/1'
    const redactor = createMetadataRedactor([secret])
    const base64 = Buffer.from(secret).toString('base64')
    expect(redactor.redact(base64)).toBe('[REDACTED]')
    expect(redactor.redact(base64.toLowerCase())).toBe(base64.toLowerCase())
    expect(redactor.redact(secret.toLowerCase())).toBe(secret.toLowerCase())
    expect(redactor.redact(encodeURIComponent(secret).toLowerCase())).toBe(
      encodeURIComponent(secret).toLowerCase(),
    )
    expect(redactor.redact('k=Synthetic%2bValue%2F1')).toBe('k=[REDACTED]')
  })

  it('normalizes mixed and fully percent-encoded forms', () => {
    const secret = "a!*()'b c"
    const redactor = createMetadataRedactor([secret])
    // Python's quote(secret, safe='') escapes characters encodeURIComponent keeps.
    expect(redactor.redact('x=a%21%2A%28%29%27b%20c;')).toBe('x=[REDACTED];')
    const full = [...Buffer.from(secret)]
      .map((byte) => `%${byte.toString(16).padStart(2, '0')}`)
      .join('')
    expect(redactor.redact(`<${full}>`)).toBe('<[REDACTED]>')
    expect(redactor.redact('q=a!*()%27b+c')).toBe('q=[REDACTED]')
    expect(redactor.redact('/caf%C3%A9')).toBe('/caf%C3%A9')
    expect(createMetadataRedactor(['café']).redact('/caf%c3%A9/')).toBe('/[REDACTED]/')
  })

  it('matches hex, JSON-escaped, Latin-1, and Basic forms', () => {
    const secret = 'quote"back\\slash/é✓'
    const redactor = createMetadataRedactor([secret])
    const bytes = Buffer.from(secret)
    expect(redactor.redact(bytes.toString('hex'))).toBe('[REDACTED]')
    expect(redactor.redact(bytes.toString('hex').toUpperCase())).toBe('[REDACTED]')
    expect(redactor.redact(`{"t":${JSON.stringify(secret)}}`)).toBe('{"t":"[REDACTED]"}')
    expect(redactor.redact('"quote\\"back\\\\slash\\/\\u00e9\\u2713"')).toBe('"[REDACTED]"')
    expect(redactor.redact(bytes.toString('latin1'))).toBe('[REDACTED]')
    for (const user of ['u', 'us', 'usr']) {
      const basic = Buffer.from(`${user}:${secret}`).toString('base64')
      expect(redactor.redact(`Basic ${basic}`)).toContain('[REDACTED]')
    }
  })

  it('matches a secret with surrounding HTTP whitespace after Fetch trims it', () => {
    const redactor = createMetadataRedactor(['  synthetic-padded\t'])
    expect(redactor.redact('synthetic-padded')).toBe('[REDACTED]')
  })

  it('folds case only for header names', () => {
    const redactor = createMetadataRedactor(['Synthetic-Key'])
    expect(redactor.matchesName('x-synthetic-key')).toBe(true)
    expect(redactor.redact('x-synthetic-key')).toBe('x-synthetic-key')
  })

  it('handles secrets of 32 KB and more without building a pattern', () => {
    const secret = `${'A1b2+/%? '.repeat(4000)}tail`
    expect(secret.length).toBeGreaterThan(32 * 1024)
    const redactor = createMetadataRedactor([secret])
    expect(redactor.redact(`x ${secret} y`)).toBe('x [REDACTED] y')
    expect(redactor.redact(`x ${Buffer.from(secret).toString('base64')} y`)).toBe('x [REDACTED] y')
    expect(redactor.redact(`x ${encodeURIComponent(secret)} y`)).toBe('x [REDACTED] y')
  })

  it('scans many secrets over large headers in bounded time', () => {
    const secrets = Array.from({ length: 200 }, (_, index) => `synthetic-secret-${String(index)}-x`)
    const redactor = createMetadataRedactor(secrets)
    const header = `${'a%20b-'.repeat(1365)}${secrets[150] ?? ''}`
    expect(header.length).toBeGreaterThan(8 * 1024)
    const started = performance.now()
    for (let round = 0; round < 20; round++) {
      expect(redactor.redact(header).endsWith('[REDACTED]')).toBe(true)
    }
    // About 20 headers of 8 KB against 200 secrets; generous for shared CI runners.
    expect(performance.now() - started).toBeLessThan(2000)
  })
})
