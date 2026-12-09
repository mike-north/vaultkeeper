import { Buffer } from 'node:buffer'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { delegatedFetch } from '../../../src/access/delegated-fetch.js'
import type { FetchRequest } from '../../../src/access/types.js'
import { FetchError, VaultError } from '../../../src/errors.js'

// Mock the global fetch
const mockFetch = vi.fn<typeof fetch>()
global.fetch = mockFetch

function makeOkResponse(body = ''): Response {
  return new Response(body, { status: 200 })
}

beforeEach(() => {
  mockFetch.mockReset()
})

describe('delegatedFetch', () => {
  describe('URL placeholder replacement', () => {
    it('replaces {{secret}} in the URL', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com/token/{{secret}}' }

      await delegatedFetch('my-secret', request)

      expect(mockFetch).toHaveBeenCalledWith(
        'https://example.com/token/my-secret',
        expect.any(Object),
      )
    })

    it('replaces multiple occurrences of {{secret}} in the URL', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com/{{secret}}/{{secret}}' }

      await delegatedFetch('abc', request)

      expect(mockFetch).toHaveBeenCalledWith('https://example.com/abc/abc', expect.any(Object))
    })

    it('leaves URL unchanged when no placeholder present', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com/path' }

      await delegatedFetch('secret', request)

      expect(mockFetch).toHaveBeenCalledWith('https://example.com/path', expect.any(Object))
    })
  })

  describe('header placeholder replacement', () => {
    it('replaces {{secret}} in header values', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = {
        url: 'https://example.com',
        headers: { Authorization: 'Bearer {{secret}}', 'X-Other': 'static' },
      }

      await delegatedFetch('tok123', request)

      expect(mockFetch).toHaveBeenCalledWith(
        'https://example.com',
        expect.objectContaining({
          headers: { Authorization: 'Bearer tok123', 'X-Other': 'static' },
        }),
      )
    })

    it('omits headers key from fetch when no headers provided', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com' }

      await delegatedFetch('s', request)

      const lastCall = mockFetch.mock.lastCall
      expect(lastCall).toBeDefined()
      if (lastCall !== undefined) {
        const [, init] = lastCall
        expect(init).not.toHaveProperty('headers')
      }
    })
  })

  describe('body placeholder replacement', () => {
    it('replaces {{secret}} in the body', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = {
        url: 'https://example.com',
        method: 'POST',
        body: '{"password":"{{secret}}"}',
      }

      await delegatedFetch('p@ssw0rd', request)

      expect(mockFetch).toHaveBeenCalledWith(
        'https://example.com',
        expect.objectContaining({ body: '{"password":"p@ssw0rd"}' }),
      )
    })

    it('omits body key from fetch when no body provided', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com' }

      await delegatedFetch('s', request)

      const lastCall = mockFetch.mock.lastCall
      expect(lastCall).toBeDefined()
      if (lastCall !== undefined) {
        const [, init] = lastCall
        expect(init).not.toHaveProperty('body')
      }
    })
  })

  describe('method forwarding', () => {
    it('forwards the method to fetch', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com', method: 'PUT' }

      await delegatedFetch('s', request)

      expect(mockFetch).toHaveBeenCalledWith(
        'https://example.com',
        expect.objectContaining({ method: 'PUT' }),
      )
    })

    it('omits method key from fetch when no method provided', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com' }

      await delegatedFetch('s', request)

      const lastCall = mockFetch.mock.lastCall
      expect(lastCall).toBeDefined()
      if (lastCall !== undefined) {
        const [, init] = lastCall
        expect(init).not.toHaveProperty('method')
      }
    })
  })

  describe('return value', () => {
    it.each([204, 205, 304])('preserves null bodies and numeric status %i', async (status) => {
      mockFetch.mockResolvedValueOnce(new Response(null, { status }))

      const result = await delegatedFetch('s', { url: 'https://example.com' })

      expect(result.status).toBe(status)
      expect(result.ok).toBe(status !== 304)
      expect(result.body).toBeNull()
      await expect(result.text()).resolves.toBe('')
    })

    it('keeps media metadata for body operations', async () => {
      mockFetch.mockResolvedValueOnce(
        new Response('name=value', {
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        }),
      )

      const result = await delegatedFetch('synthetic-value', { url: 'https://example.com' })
      const blob = await result.clone().blob()
      expect(blob.type).toBe('application/x-www-form-urlencoded')
      await expect(blob.text()).resolves.toBe('name=value')
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- Verify the native URL-encoded body operation.
      const form = await result.formData()
      expect(form.get('name')).toBe('value')
    })

    it('parses form bodies whose media type contains the secret', async () => {
      mockFetch.mockResolvedValueOnce(
        new Response('name=value&other=2', {
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        }),
      )

      const result = await delegatedFetch('form', { url: 'https://example.com' })
      expect(result.headers.get('content-type')).toBe('application/x-www-[REDACTED]-urlencoded')
      const copy = result.clone()
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- Verify the URL-encoded body operation.
      const form = await result.formData()
      expect(form.get('name')).toBe('value')
      expect(form.get('other')).toBe('2')
      // A clone's own clone carries the private media type too.
      const nested = copy.clone()
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- Verify the URL-encoded body operation.
      expect((await copy.formData()).get('name')).toBe('value')
      // The blob type derives from the redacted header, never the original.
      // `[REDACTED]` makes it an invalid MIME type, so the type is empty.
      const blob = await nested.blob()
      expect(blob.type).toBe('')
      await expect(blob.text()).resolves.toBe('name=value&other=2')
    })

    it('parses multipart bodies whose boundary contains the secret, without exposing it', async () => {
      const secret = 'synthetic-boundary-credential'
      const boundary = `----${secret}`
      const body = [
        `--${boundary}`,
        'Content-Disposition: form-data; name="field"',
        '',
        'value',
        `--${boundary}--`,
        '',
      ].join('\r\n')
      const contentType = `multipart/form-data; boundary=${boundary}`
      mockFetch.mockResolvedValueOnce(
        new Response(body, { headers: { 'Content-Type': contentType } }),
      )

      const result = await delegatedFetch(secret, { url: 'https://example.com' })
      expect(result.headers.get('content-type')).toBe(
        'multipart/form-data; boundary=----[REDACTED]',
      )
      const copy = result.clone()
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- Verify the multipart body operation.
      expect((await result.formData()).get('field')).toBe('value')
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- Verify the multipart body operation.
      expect((await copy.formData()).get('field')).toBe('value')

      // The original media type is not reachable from the response instance.
      for (const response of [result, copy]) {
        for (const key of Reflect.ownKeys(response)) {
          const value: unknown = Reflect.get(response, key)
          if (typeof value === 'string') {
            expect(value).not.toContain(secret)
          }
        }
        expect([...response.headers].join('\n')).not.toContain(secret)
      }
    })

    it('does not echo the private media type when form parsing fails', async () => {
      const secret = 'synthetic-boundary-credential'
      mockFetch.mockResolvedValueOnce(
        new Response('not multipart', {
          headers: { 'Content-Type': `multipart/form-data; boundary=${secret}` },
        }),
      )

      const result = await delegatedFetch(secret, { url: 'https://example.com' })
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- Verify the multipart body operation.
      const error: unknown = await result.formData().then(
        () => undefined,
        (reason: unknown) => reason,
      )
      expect(error).toBeInstanceOf(TypeError)
      expect(String(error)).not.toContain(secret)
      expect(error).not.toHaveProperty('cause')
      expect(result.bodyUsed).toBe(true)
    })

    it('redacts secrets from header values, the reason phrase, and the URL', async () => {
      const secret = 'synthetic/value+1'
      const transport = new Response('body', {
        status: 401,
        statusText: `Rejected ${secret}`,
        headers: [
          ['Content-Type', 'text/plain; charset=utf-8'],
          ['Cache-Control', 'no-store'],
          ['X-Echo', `prefix ${secret} suffix`],
          ['X-Percent', `k=${encodeURIComponent(secret).toLowerCase()}`],
          ['X-Base64', Buffer.from(`user:${secret}`).toString('base64')],
          ['Set-Cookie', `echo=${encodeURIComponent(secret)}`],
          ['Set-Cookie', 'plain=1'],
        ],
      })
      Object.defineProperty(transport, 'url', {
        value: `https://example.com/v1?key=${encodeURIComponent(secret)}`,
      })
      mockFetch.mockResolvedValueOnce(transport)

      const result = await delegatedFetch(secret, { url: 'https://example.com/v1?key={{secret}}' })

      expect(result.status).toBe(401)
      expect(result.statusText).toBe('Rejected [REDACTED]')
      expect(result.url).toBe('https://example.com/v1?key=[REDACTED]')
      expect(result.headers.get('content-type')).toBe('text/plain; charset=utf-8')
      expect(result.headers.get('cache-control')).toBe('no-store')
      expect(result.headers.get('x-echo')).toBe('prefix [REDACTED] suffix')
      expect(result.headers.get('x-percent')).toBe('k=[REDACTED]')
      expect(result.headers.get('x-base64')).toContain('[REDACTED]')
      expect(result.headers.getSetCookie()).toEqual(['echo=[REDACTED]', 'plain=1'])
      expect(result.clone().headers.get('x-echo')).toBe('prefix [REDACTED] suffix')
      expect(result.clone().url).toBe('https://example.com/v1?key=[REDACTED]')
      await expect(result.text()).resolves.toBe('body')
    })

    it('redacts a short secret in Basic credentials and an IDNA label in headers', async () => {
      const shortSecret = 'abc'
      const idnaSecret = 'synthetic-café-credential'
      const { hostname } = new URL(`https://api-${idnaSecret}.example/`)
      mockFetch.mockResolvedValueOnce(
        new Response('body', {
          headers: [
            ['X-Basic', `Basic ${Buffer.from(`user:${shortSecret}`).toString('base64')}`],
            ['X-Location', `https://${hostname}/result`],
          ],
        }),
      )

      const result = await delegatedFetch(
        { short: shortSecret, idna: idnaSecret },
        { url: 'https://api-{{secret:idna}}.example/result?k={{secret:short}}' },
      )

      expect(result.headers.get('x-basic')).toBe('Basic [REDACTED]')
      expect(result.headers.get('x-location')).toBe('https://[REDACTED].example/result')
      expect(result.url).not.toContain('xn--')
      await expect(result.text()).resolves.toBe('body')
    })

    it('rebuilds the URL from the template so no secret suffix survives', async () => {
      const secret = "a{b?c'd-SECRETTAIL"
      const transport = new Response('body')
      Object.defineProperty(transport, 'url', {
        value: `https://example.com/a%7Bb?c%27d-SECRETTAIL`,
      })
      mockFetch.mockResolvedValueOnce(transport)

      const result = await delegatedFetch(secret, { url: 'https://example.com/{{secret}}#frag' })

      expect(result.url).toBe('https://example.com/[REDACTED]')
      expect(result.clone().url).toBe('https://example.com/[REDACTED]')
    })

    it('keeps the template text for a URL whose host holds a placeholder', async () => {
      mockFetch.mockResolvedValueOnce(new Response(null, { status: 204 }))

      const result = await delegatedFetch(
        { host: 'synthetic' },
        { url: 'https://{{secret:host}}.example.com/x?q=1#frag' },
      )

      expect(result.url).toBe('https://[REDACTED].example.com/x?q=1')
    })

    it.each(['k/abcdefghij1234', 'P@ss', 'ab#cdefghijkl', 'q?abcdefgh'])(
      'leaves unrelated headers and statusText intact for secret %j',
      async (secret) => {
        mockFetch.mockResolvedValueOnce(
          new Response('body', {
            statusText: 'OK',
            headers: {
              Connection: 'keep-alive',
              'Keep-Alive': 'timeout=5',
              'Access-Control-Allow-Origin': '*',
              'X-Echo': `t=${secret}`,
            },
          }),
        )

        const result = await delegatedFetch(secret, { url: 'https://example.com/?k={{secret}}' })

        expect(result.statusText).toBe('OK')
        expect(result.headers.get('connection')).toBe('keep-alive')
        expect(result.headers.get('keep-alive')).toBe('timeout=5')
        expect(result.headers.get('access-control-allow-origin')).toBe('*')
        expect(result.headers.get('x-echo')).toBe('t=[REDACTED]')
      },
    )

    it('exposes a reason phrase that the Response constructor rejects', async () => {
      const transport = new Response('body')
      Object.defineProperty(transport, 'statusText', { value: 'Okay ✓ synthetic-key' })
      mockFetch.mockResolvedValueOnce(transport)

      const result = await delegatedFetch('synthetic-key', { url: 'https://example.com' })

      expect(result.statusText).toBe('Okay ✓ [REDACTED]')
      expect(result.clone().statusText).toBe('Okay ✓ [REDACTED]')
      await expect(result.text()).resolves.toBe('body')
    })

    it('does not echo a metadata processing failure', async () => {
      const secret = 'synthetic-metadata-secret'
      const encoded = Buffer.from(secret).toString('base64')
      const transport = new Response('body')
      Object.defineProperty(transport, 'headers', {
        get: () => {
          throw new FetchError(`bad header ${secret} ${encoded}`, encoded)
        },
      })
      mockFetch.mockResolvedValueOnce(transport)

      const failure = delegatedFetch(secret, { url: 'https://example.com' })

      await expect(failure).rejects.toThrow(
        'Fetch failed for https://example.com: the response metadata could not be processed',
      )
    })

    it('redacts encoded secret forms from a transport error', async () => {
      const secret = 'synthetic-transport-secret'
      const encoded = Buffer.from(secret).toString('base64')
      mockFetch.mockRejectedValueOnce(new Error(`rejected ${encoded}`))

      const failure = delegatedFetch(secret, { url: 'https://example.com' })

      await expect(failure).rejects.toThrow(
        'Fetch failed for https://example.com: rejected [REDACTED]',
      )
    })

    it('redacts nested and whitespace-only secrets in a transport error', async () => {
      const secrets = { a: 'abcKEY', b: 'abcKEY-123\ntail', c: '  ' }
      mockFetch.mockRejectedValueOnce(new Error('rejected abcKEY-123\ntail and abcKEY here'))

      const failure = delegatedFetch(secrets, { url: 'https://example.com' })

      await expect(failure).rejects.toThrow(
        'Fetch failed for https://example.com: rejected [REDACTED] and [REDACTED] here',
      )
    })

    it('drops headers whose names contain a named secret', async () => {
      mockFetch.mockResolvedValueOnce(
        new Response(null, {
          status: 204,
          headers: { 'X-Synthetic-Key': 'present', 'X-Other': 'kept' },
        }),
      )

      const result = await delegatedFetch(
        { apiKey: 'synthetic-key', blank: ' ' },
        { url: 'https://example.com' },
      )

      expect([...result.headers]).toEqual([['x-other', 'kept']])
    })

    it('exposes a stream that can fail after the response has been returned', async () => {
      const stream = new TransformStream<Uint8Array>()
      const writer = stream.writable.getWriter()
      mockFetch.mockResolvedValueOnce(new Response(stream.readable))

      const result = await delegatedFetch('s', { url: 'https://example.com' })
      const interrupted = new FetchError('Synthetic interruption', 'https://example.com')
      const bodyFailure = expect(result.arrayBuffer()).rejects.toBe(interrupted)
      await writer.abort(interrupted)

      expect(result.bodyUsed).toBe(true)
      await bodyFailure
    })
  })

  describe('named-secret mode (Record)', () => {
    it('replaces {{secret:name}} in the URL', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = {
        url: 'https://example.com/{{secret:apiKey}}/data',
      }

      await delegatedFetch({ apiKey: 'key123' }, request)

      expect(mockFetch).toHaveBeenCalledWith('https://example.com/key123/data', expect.any(Object))
    })

    it('replaces multiple named secrets in headers', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = {
        url: 'https://example.com',
        headers: {
          Authorization: 'Bearer {{secret:token}}',
          'X-Api-Key': '{{secret:apiKey}}',
        },
      }

      await delegatedFetch({ token: 'tok', apiKey: 'key' }, request)

      expect(mockFetch).toHaveBeenCalledWith(
        'https://example.com',
        expect.objectContaining({
          headers: {
            Authorization: 'Bearer tok',
            'X-Api-Key': 'key',
          },
        }),
      )
    })

    it('replaces named secrets in body', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = {
        url: 'https://example.com',
        method: 'POST',
        body: '{"user":"{{secret:user}}","pass":"{{secret:pass}}"}',
      }

      await delegatedFetch({ user: 'alice', pass: 'p@ss' }, request)

      expect(mockFetch).toHaveBeenCalledWith(
        'https://example.com',
        expect.objectContaining({
          body: '{"user":"alice","pass":"p@ss"}',
        }),
      )
    })

    it('replaces named secrets across url, headers, and body', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = {
        url: 'https://{{secret:host}}/api',
        method: 'POST',
        headers: { Authorization: 'Bearer {{secret:token}}' },
        body: '{"key":"{{secret:apiKey}}"}',
      }

      await delegatedFetch({ host: 'secure.example.com', token: 'jwt', apiKey: 'k' }, request)

      expect(mockFetch).toHaveBeenCalledWith(
        'https://secure.example.com/api',
        expect.objectContaining({
          headers: { Authorization: 'Bearer jwt' },
          body: '{"key":"k"}',
        }),
      )
    })
  })

  describe('negative cases', () => {
    it('wraps a missing global fetch in a typed FetchError', async () => {
      vi.stubGlobal('fetch', mockFetch)
      try {
        Reflect.deleteProperty(globalThis, 'fetch')
        expect('fetch' in globalThis).toBe(false)
        await expect(delegatedFetch('s', { url: 'https://example.invalid' })).rejects.toThrow(
          FetchError,
        )
      } finally {
        vi.unstubAllGlobals()
      }
    })

    // Regression test for the audit in
    // https://github.com/mike-north/vaultkeeper/issues/71: delegatedFetch()
    // previously let a raw fetch() rejection escape untyped, the same
    // "raw error from node:crypto/fetch/spawn reaches the caller" pattern
    // fixed for sign(). It must now surface a typed FetchError.
    it('wraps a fetch rejection in a typed FetchError', async () => {
      mockFetch.mockRejectedValue(new Error('network error'))
      const request: FetchRequest = { url: 'https://example.com' }

      await expect(delegatedFetch('s', request)).rejects.toThrow(FetchError)
      await expect(delegatedFetch('s', request)).rejects.toThrow('network error')
    })

    // Issue #460: Fetch trims a header value before rejecting it and quotes
    // the trimmed value in its error, so the exact secret does not match it.
    it.each(['line1\nline2 \n', ' line1\nline2', '\tline1\rline2\n'])(
      'reports an invalid secret header value with a fixed message (%j)',
      async (secret) => {
        // Prove the premise: the native error quotes a trimmed form of the secret.
        let nativeMessage = ''
        try {
          new Headers().append('Authorization', `Bearer ${secret}`)
        } catch (error) {
          nativeMessage = error instanceof Error ? error.message : String(error)
        }
        expect(nativeMessage).toContain('line1')

        const request: FetchRequest = {
          url: 'https://example.com',
          headers: { Authorization: 'Bearer {{secret}}' },
        }
        let caught: unknown
        try {
          await delegatedFetch(secret, request)
        } catch (error) {
          caught = error
        }

        expect(caught).toBeInstanceOf(FetchError)
        const message = caught instanceof Error ? caught.message : ''
        expect(message).toBe(
          'Fetch failed for https://example.com: request header "Authorization" has an invalid name or value',
        )
        expect(message).not.toContain('line1')
        expect(message).not.toContain('line2')
        expect(caught).not.toHaveProperty('cause')
        expect(mockFetch).not.toHaveBeenCalled()
      },
    )

    // Review follow-up on #460: header validation must run before the lease
    // recheck (beforeDispatch) and before fetch, so nothing is dispatched.
    it('rejects an invalid header before beforeDispatch and fetch run', async () => {
      const beforeDispatch = vi.fn()
      const request: FetchRequest = {
        url: 'https://example.com',
        headers: { Authorization: 'Bearer {{secret}}' },
      }
      await expect(delegatedFetch('line1\nline2', request, beforeDispatch)).rejects.toThrow(
        'request header "Authorization" has an invalid name or value',
      )
      expect(beforeDispatch).not.toHaveBeenCalled()
      expect(mockFetch).not.toHaveBeenCalled()
    })

    // Review follow-up on #460: a secret with a tab or line break in the URL
    // (for example one stored with a trailing newline) must still be sent, as
    // before this PR. The URL parser removes tab/CR/LF, so the redactor also
    // covers that wire form.
    it.each(['line1\nline2', 'a-token\tb', 'tok-abc\r\n', 'tok-abc\n'])(
      'dispatches a resolved URL containing a tab or line break (%j)',
      async (secret) => {
        mockFetch.mockResolvedValueOnce(makeOkResponse())
        const beforeDispatch = vi.fn()
        await delegatedFetch(
          secret,
          { url: 'https://example.com/k?key={{secret}}' },
          beforeDispatch,
        )
        expect(beforeDispatch).toHaveBeenCalledOnce()
        expect(mockFetch).toHaveBeenCalledWith(
          `https://example.com/k?key=${secret}`,
          expect.any(Object),
        )
      },
    )

    it.each([
      // Interior tab/CR/LF are removed anywhere in the URL.
      ['line1\nline2-tok', 'line1line2-tok'],
      ['sk\tlive\r\nabc', 'sklive' + 'abc'],
      // C0 controls and spaces are stripped at the URL's end.
      ['sk-live-abc\u0001', 'sk-live-abc'],
      ['sk-live-abc\u0002\r\n', 'sk-live-abc'],
    ])(
      'redacts the URL-parser wire form of %j reflected in a header or error',
      async (secret, wire) => {
        // Premise: the URL parser sends exactly `wire` for this secret.
        expect(new URL(`https://example.com/k?key=${secret}`).searchParams.get('key')).toBe(wire)

        const request: FetchRequest = { url: 'https://example.com/k?key={{secret}}' }
        mockFetch.mockResolvedValueOnce(
          new Response('', { status: 200, headers: { 'X-Echo': `key=${wire}` } }),
        )
        const response = await delegatedFetch(secret, request)
        expect(response.headers.get('X-Echo')).toBe('key=[REDACTED]')

        mockFetch.mockRejectedValueOnce(new TypeError(`connect failed for key=${wire}`))
        await expect(delegatedFetch(secret, request)).rejects.toMatchObject({
          message:
            'Fetch failed for https://example.com/k?key={{secret}}: connect failed for key=[REDACTED]',
        })
      },
    )

    // Review follow-up on #460: in a special-scheme (http/https) URL the
    // parser turns `\` in the path into `/`, so the wire form differs from
    // the secret and must be redacted when reflected.
    it.each([
      ['sk\\live\\abc123', 'sk/live/abc123'],
      ['sk\\live\tabc\n', 'sk/liveabc'],
    ])('redacts the backslash-to-slash wire form of %j in a path', async (secret, wire) => {
      // Premise: the URL parser sends exactly `wire` for this secret.
      expect(new URL(`https://example.com/p/${secret}`).pathname).toBe(`/p/${wire}`)

      const request: FetchRequest = { url: 'https://example.com/p/{{secret}}' }
      mockFetch.mockResolvedValueOnce(
        new Response('', {
          status: 404,
          statusText: `no /p/${wire}`,
          headers: { 'X-Echo': `path=/p/${wire}` },
        }),
      )
      const response = await delegatedFetch(secret, request)
      expect(response.headers.get('X-Echo')).toBe('path=/p/[REDACTED]')
      expect(response.statusText).toBe('no /p/[REDACTED]')

      mockFetch.mockRejectedValueOnce(new TypeError(`connect failed for /p/${wire}`))
      await expect(delegatedFetch(secret, request)).rejects.toMatchObject({
        message:
          'Fetch failed for https://example.com/p/{{secret}}: connect failed for /p/[REDACTED]',
      })
    })

    it('still accepts a secret with a tab in a header-free body', async () => {
      mockFetch.mockResolvedValueOnce(makeOkResponse())
      const request: FetchRequest = { url: 'https://example.com', body: '{{secret}}' }
      await delegatedFetch('a\tb', request)
      expect(mockFetch).toHaveBeenCalledOnce()
    })

    it.each([
      ['trim()', (value: string) => value.trim()],
      ['trimStart()', (value: string) => value.trimStart()],
      ['trimEnd()', (value: string) => value.trimEnd()],
    ])(
      'redacts the %s form of a secret from a transport error (issue #460)',
      async (_label, form) => {
        const secret = '\nsk_synthetic\nline2 \n'
        mockFetch.mockRejectedValueOnce(new TypeError(`rejected "${form(secret)}"`))
        const request: FetchRequest = { url: 'https://example.com', body: '{{secret}}' }

        await expect(delegatedFetch(secret, request)).rejects.toMatchObject({
          message: 'Fetch failed for https://example.com: rejected "[REDACTED]"',
        })
      },
    )

    it('FetchError is an instance of VaultError', async () => {
      mockFetch.mockRejectedValueOnce(new Error('network error'))
      const request: FetchRequest = { url: 'https://example.com' }

      let caught: unknown
      try {
        await delegatedFetch('s', request)
      } catch (error) {
        caught = error
      }
      expect(caught).toBeInstanceOf(VaultError)
    })

    it('does not echo an injected secret from the URL into the FetchError message or url field', async () => {
      // Underlying network errors routinely embed the resolved URL (with the
      // injected secret) in their own message — e.g. DNS failures produce
      // `getaddrinfo ENOTFOUND <host>`. The thrown FetchError must not carry
      // that secret in its message or its `url` field.
      const secret = 'super-secret-value'
      mockFetch.mockRejectedValue(new Error(`getaddrinfo ENOTFOUND example.com/token/${secret}`))
      const request: FetchRequest = { url: 'https://example.com/token/{{secret}}' }

      let caught: unknown
      try {
        await delegatedFetch(secret, request)
      } catch (error) {
        caught = error
      }

      expect(caught).toBeInstanceOf(FetchError)
      const message = caught instanceof Error ? caught.message : ''
      expect(message).not.toContain(secret)
      // Diagnostic detail (the error class/code) is preserved after redaction.
      expect(message).toContain('ENOTFOUND')
      const url = caught instanceof FetchError ? caught.url : ''
      expect(url).not.toContain(secret)
      expect(url).toBe('https://example.com/token/{{secret}}')
    })

    it('redacts a transport diagnostic with the dispatched URL template after request reuse', async () => {
      const secret = 'synthetic-secret'
      const url = 'https://example.com/token/{{secret}}'
      const resolvedUrl = `https://example.com/token/${secret}`
      mockFetch.mockRejectedValueOnce(new Error(`Transport rejected ${resolvedUrl}`))
      const request: FetchRequest = { url }

      const result = delegatedFetch(secret, request)
      request.url = 'https://example.com/later-request'

      await expect(result).rejects.toMatchObject({
        url,
        message: `Fetch failed for ${url}: Transport rejected ${url}`,
      })
    })

    it('redacts a named injected secret from the FetchError message', async () => {
      const secret = 'named-secret-value'
      mockFetch.mockRejectedValue(new Error(`ECONNREFUSED https://example.com/${secret}/resource`))
      const request: FetchRequest = { url: 'https://example.com/{{secret:token}}/resource' }

      let caught: unknown
      try {
        await delegatedFetch({ token: secret }, request)
      } catch (error) {
        caught = error
      }

      expect(caught).toBeInstanceOf(FetchError)
      const message = caught instanceof Error ? caught.message : ''
      expect(message).not.toContain(secret)
      expect(message).toContain('ECONNREFUSED')
    })
  })
})
