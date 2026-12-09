import { Buffer } from 'node:buffer'
import { afterEach, describe, expect, it, vi } from 'vitest'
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
  'application/x-www-form-urlencoded',
]

describe('createMetadataRedactor', () => {
  it.each([
    'k/abcdefghij1234',
    'P@ss',
    'ab#cdefghijkl',
    'q?OKAY-secret',
    'user@host/x?y#z',
    'a/credential+123',
  ])('never redacts part of the secret %j or ordinary text', (secret) => {
    const redactor = createMetadataRedactor([secret])
    for (const text of ORDINARY) {
      expect(redactor.redact(text)).toBe(text)
    }
    expect(redactor.redact('Connection: keep-alive')).toBe('Connection: keep-alive')
    expect(redactor.matchesName('keep-alive')).toBe(false)
    expect(redactor.matchesName('access-control-allow-origin')).toBe(false)
    expect(redactor.redact(`a ${secret} b`)).toBe('a [REDACTED] b')
    expect(redactor.redact(`a ${encodeURIComponent(secret)} b`)).toBe('a [REDACTED] b')
  })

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

  it('redacts a Basic token that embeds a short secret at any alignment', () => {
    const redactor = createMetadataRedactor(['abc'])
    expect(redactor.redact('Basic dXNlcjphYmM=')).toBe('Basic [REDACTED]')
    for (const user of ['', 'u', 'us', 'usr', 'user']) {
      const basic = Buffer.from(`${user}:abc`).toString('base64')
      expect(redactor.redact(`Basic ${basic}`)).toBe('Basic [REDACTED]')
    }
    const other = `Basic ${Buffer.from('user:xyz').toString('base64')}`
    expect(redactor.redact(other)).toBe(other)
  })

  it('redacts an IDNA hostname label that contains the secret', () => {
    const secret = 'synthetic-café-credential'
    const redactor = createMetadataRedactor([secret])
    const { hostname } = new URL(`https://api-${secret}.example/result`)
    expect(hostname).toMatch(/^xn--/)
    expect(redactor.redact(`https://${hostname}/result`)).toBe('https://[REDACTED].example/result')
    expect(redactor.redact(`https://${hostname.toUpperCase()}/r`)).toBe(
      'https://[REDACTED].EXAMPLE/r',
    )
    const unrelated = new URL('https://api-café.example/').hostname
    expect(redactor.redact(unrelated)).toBe(unrelated)
  })

  it('matches a secret with surrounding HTTP whitespace after Fetch trims it', () => {
    const redactor = createMetadataRedactor(['  synthetic-padded\t'])
    expect(redactor.redact('synthetic-padded')).toBe('[REDACTED]')
  })

  it.each([
    ['trim()', (value: string) => value.trim()],
    ['trimStart()', (value: string) => value.trimStart()],
    ['trimEnd()', (value: string) => value.trimEnd()],
  ])('matches the %s form of a secret with surrounding newlines (issue #460)', (_label, form) => {
    const secret = '\nline1\nline2 \n'
    const redactor = createMetadataRedactor([secret])
    const text = `Headers.append: "Bearer ${form(secret)}" is an invalid header value.`
    const out = redactor.redact(text)
    expect(out).toBe('Headers.append: "Bearer [REDACTED]" is an invalid header value.')
    // Encoded forms are built from the trimmed value as well.
    expect(redactor.redact(`k=${encodeURIComponent(form(secret))}`)).toBe('k=[REDACTED]')
  })

  it.each(['tok-abc123\u0085', '\u001ctok-abc123', 'tok-abc123\u0000'])(
    'matches the core of a secret edged with whitespace that ECMAScript keeps (%j)',
    (secret) => {
      const redactor = createMetadataRedactor([secret])
      expect(redactor.redact('X-Echo: tok-abc123')).toBe('X-Echo: [REDACTED]')
    },
  )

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

  it('matches form-encoded spaces without any percent escape', () => {
    const redactor = createMetadataRedactor(['my pass'])
    expect(redactor.redact('q=my+pass')).toBe('q=[REDACTED]')
    expect(redactor.redact('q=my+other')).toBe('q=my+other')
    const ascii = createMetadataRedactor(['synthetic credential'])
    expect(ascii.redact('k=synthetic+credential')).toBe('k=[REDACTED]')
  })

  it('matches percent-encoded base64, hex, and JSON forms', () => {
    const secret = 'synthetic>?secret~'
    const redactor = createMetadataRedactor([secret])
    const basic = Buffer.from(`u:${secret}`).toString('base64')
    expect(basic).toMatch(/[+/]/)
    const cookie = `session=${encodeURIComponent(basic)}; Path=/`
    expect(cookie).toMatch(/%2[BF]/)
    expect(redactor.redact(cookie)).toBe('session=[REDACTED]; Path=/')
    const plain = Buffer.from(secret).toString('base64')
    expect(redactor.redact(`t=${encodeURIComponent(plain)}`)).toBe('t=[REDACTED]')
    const hex = Buffer.from(secret).toString('hex')
    const escapedHex = [...Buffer.from(hex)].map((byte) => `%${byte.toString(16)}`).join('')
    expect(redactor.redact(`h=${escapedHex}`)).toBe('h=[REDACTED]')
    const json = createMetadataRedactor(['quote"secret'])
    expect(json.redact(`j=${encodeURIComponent('{"t":"quote\\"secret"}')}`)).toBe(
      `j=${encodeURIComponent('{"t":"')}[REDACTED]${encodeURIComponent('"}')}`,
    )
  })

  it('covers every overlapping occurrence of a periodic secret', () => {
    const redactor = createMetadataRedactor(['abab'])
    expect(redactor.redact('xababababy')).toBe('x[REDACTED]y')
    expect(redactor.redact('xabababy')).toBe('x[REDACTED]y')
    expect(createMetadataRedactor(['aa']).redact('baaaaab')).toBe('b[REDACTED]b')
  })

  it('scans periodic text against a periodic secret in bounded time', () => {
    const secret = 'z'.repeat(32 * 1024)
    const redactor = createMetadataRedactor([secret])
    const header = `<${'z'.repeat(512 * 1024)}>`
    const started = performance.now()
    expect(redactor.redact(header)).toBe('<[REDACTED]>')
    // A re-search at every offset compares about 16 billion characters here.
    expect(performance.now() - started).toBeLessThan(2000)
  })

  describe('temporary secret buffers', () => {
    afterEach(() => {
      vi.restoreAllMocks()
    })

    it('are zeroed after the forms are built and after token decoding', () => {
      const secret = 'Synthetic-Zeroing-Value/é'
      const created: Buffer[] = []
      const from = Buffer.from.bind(Buffer)
      const concat = Buffer.concat.bind(Buffer)
      vi.spyOn(Buffer, 'from').mockImplementation((...args: Parameters<typeof from>) => {
        const buffer = from(...args)
        created.push(buffer)
        return buffer
      })
      vi.spyOn(Buffer, 'concat').mockImplementation((...args: Parameters<typeof concat>) => {
        const buffer = concat(...args)
        created.push(buffer)
        return buffer
      })

      const redactor = createMetadataRedactor([` ${secret} `])
      expect(created.length).toBeGreaterThan(0)
      const basic = `Basic ${from(`user:${secret}`).toString('base64')}`
      const before = created.length
      expect(redactor.redact(basic)).toBe('Basic [REDACTED]')
      // The decoded token is a new buffer holding the secret bytes.
      expect(created.length).toBeGreaterThan(before)

      // `from` and `concat` above are the unspied originals, so every captured
      // buffer was allocated by the redactor.
      expect(created.filter((buffer) => buffer.some((byte) => byte !== 0))).toEqual([])
    })
  })
})
