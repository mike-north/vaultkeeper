/** Exercises the public delegation boundary with native Fetch and loopback HTTP. */

import { Buffer } from 'node:buffer'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { createServer as createTcpServer } from 'node:net'
import type { Server, ServerResponse } from 'node:http'
import { setImmediate, setTimeout } from 'node:timers/promises'
import { setFlagsFromString } from 'node:v8'
import { createContext, Script } from 'node:vm'
import { describe, expect, it, vi } from 'vitest'
import { VaultKeeper } from '../../../src/index.js'
import { FetchError, VaultError } from '../../../src/errors.js'

/** Exercise authorized delegation without accessing a system credential store. */
async function authorizeFixture(secret: string): Promise<{ vault: VaultKeeper; token: string }> {
  const vault = await VaultKeeper.init({
    skipDoctor: true,
    backend: {
      type: 'test',
      displayName: 'Synthetic credential fixture',
      isAvailable: () => Promise.resolve(true),
      store: () => Promise.resolve(),
      retrieve: () => Promise.resolve(secret),
      delete: () => Promise.resolve(),
      exists: () => Promise.resolve(true),
    },
  })
  const jwe = await vault.setup('credential', { skipTrust: true })
  const { token } = await vault.authorize(jwe)
  return { vault, token }
}

/** Use an OS-assigned port so loopback fixtures can run in parallel. */
async function listen(server: Server): Promise<string> {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (address === null || typeof address === 'string') {
    throw new VaultError('Expected a loopback HTTP server address')
  }
  return `http://127.0.0.1:${String(address.port)}`
}

/** Close held responses and idle Fetch connections even when an assertion fails. */
async function close(server: Server): Promise<void> {
  const closed = once(server, 'close')
  server.close()
  server.closeAllConnections()
  await closed
}

/** Give Fetch finalizers time to run while the server still holds the body. */
async function collectGarbage(): Promise<void> {
  // Only this VM context needs the GC hook. Restore the flag before yielding.
  setFlagsFromString('--expose-gc')
  const context = createContext()
  setFlagsFromString('--no-expose-gc')
  const collect = new Script('gc()')
  for (let attempt = 0; attempt < 12; attempt++) {
    await setTimeout(5)
    collect.runInContext(context)
  }
  await setImmediate()
}

describe('VaultKeeper.fetch response metadata', () => {
  it('keeps response headers and redacts reflected credentials on a direct request', async () => {
    // A space and non-ASCII text force URL serialization to differ from the injected value.
    const secret = 'synthetic café credential'
    const credentialPath = `?credential=${encodeURIComponent(secret)}`
    const utf8AsLatin1 = Buffer.from(secret, 'utf8').toString('latin1')
    const paths: string[] = []
    const server = createServer((request, response) => {
      const url = request.url ?? ''
      paths.push(url)
      // The body is independent of the request URI. Metadata can still reflect it.
      response.setHeader('Content-Type', 'application/json')
      response.setHeader('X-Request-Id', 'req-123')
      response.setHeader('Set-Cookie', ['session=abc; Path=/', 'theme=dark'])
      response.setHeader('Content-Location', url)
      response.setHeader('X-Raw', `token ${utf8AsLatin1} end`)
      response.setHeader('X-Lower', `v=${encodeURIComponent(secret).toLowerCase()}`)
      response.setHeader('X-Form', new URLSearchParams([['k', secret]]).toString())
      response.setHeader(
        'X-Basic',
        `Basic ${Buffer.from(`user:${secret}`, 'utf8').toString('base64')}`,
      )
      response.setHeader('X-Base64', Buffer.from(secret, 'utf8').toString('base64url'))
      response.setHeader(`x-${encodeURIComponent(secret)}`, 'present')
      response.writeHead(201, `Created ${url}`)
      response.end('{"stored":true}')
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture(secret)
      const { response, vaultResponse } = await vault.fetch(token, {
        url: `${endpoint}/result?credential={{secret}}`,
      })

      expect(paths).toEqual([`/result${credentialPath}`])
      expect(vaultResponse.keyStatus).toBe('current')
      const clone = response.clone()
      const reclone = clone.clone()
      for (const result of [response, clone, reclone]) {
        expect(result).toBeInstanceOf(Response)
        expect(result.url).toBe(`${endpoint}/result?credential=[REDACTED]`)
        expect(result.redirected).toBe(false)
        expect(result.statusText).toBe('Created /result?credential=[REDACTED]')
        expect(result.type).toBe('default')
        expect(result.status).toBe(201)
        expect(result.ok).toBe(true)
        expect(result.bodyUsed).toBe(false)

        const { headers } = result
        // Ordinary headers survive unchanged.
        expect(headers.get('content-type')).toBe('application/json')
        expect(headers.get('x-request-id')).toBe('req-123')
        expect(headers.getSetCookie()).toEqual(['session=abc; Path=/', 'theme=dark'])
        // Reflected credentials are redacted in every serialized form.
        expect(headers.get('content-location')).toBe('/result?credential=[REDACTED]')
        expect(headers.get('x-raw')).toBe('token [REDACTED] end')
        expect(headers.get('x-lower')).toBe('v=[REDACTED]')
        expect(headers.get('x-form')).toBe('k=[REDACTED]')
        expect(headers.get('x-basic')).toMatch(/^Basic .*\[REDACTED\]/)
        expect(headers.get('x-base64')).toBe('[REDACTED]')
        // A header name cannot hold `[REDACTED]`, so the reflecting header is dropped.
        expect([...headers.keys()].some((name) => name.startsWith('x-synthetic'))).toBe(false)
        const metadata = [result.url, result.statusText, ...[...headers].flat()].join('\n')
        expect(metadata).not.toContain(secret)
        expect(metadata).not.toContain(utf8AsLatin1)
        expect(metadata.toLowerCase()).not.toContain(encodeURIComponent(secret).toLowerCase())
        expect(metadata).not.toContain(Buffer.from(secret, 'utf8').toString('base64url'))
      }
      expect(await response.clone().blob()).toHaveProperty('type', 'application/json')
      await expect(response.text()).resolves.toBe('{"stored":true}')
      await expect(clone.json()).resolves.toEqual({ stored: true })
      await expect(reclone.arrayBuffer()).resolves.toEqual(
        new TextEncoder().encode('{"stored":true}').buffer,
      )
      expect(response.bodyUsed).toBe(true)
      expect(clone.bodyUsed).toBe(true)
      expect(reclone.bodyUsed).toBe(true)
      expect(() => response.clone()).toThrow(TypeError)
    } finally {
      await close(server)
    }
  })

  it('redacts a secret injected only into a request header when the server echoes it', async () => {
    const secret = 'synthetic-bearer-credential'
    const server = createServer((request, response) => {
      response.writeHead(200, {
        'Content-Type': 'text/plain',
        'X-Echo-Authorization': request.headers.authorization ?? '',
        'WWW-Authenticate': `Bearer error="invalid_token", token="${secret}"`,
      })
      response.end('ok')
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture(secret)
      const { response } = await vault.fetch(token, {
        url: `${endpoint}/plain`,
        headers: { Authorization: 'Bearer {{secret}}' },
      })
      expect(response.url).toBe(`${endpoint}/plain`)
      expect(response.headers.get('content-type')).toBe('text/plain')
      expect(response.headers.get('x-echo-authorization')).toBe('Bearer [REDACTED]')
      expect(response.headers.get('www-authenticate')).toBe(
        'Bearer error="invalid_token", token="[REDACTED]"',
      )
      await expect(response.text()).resolves.toBe('ok')
    } finally {
      await close(server)
    }
  })

  it('keeps unrelated metadata intact for secrets with URL delimiters', async () => {
    for (const secret of ['k/abcdefghij1234', 'P@ss', 'ab#cdefghijkl', 'q?abcdefgh']) {
      const server = createServer((request, response) => {
        response.writeHead(200, 'OK', {
          'Access-Control-Allow-Origin': '*',
          'Keep-Alive': 'timeout=5',
          'X-Echo': request.headers['x-key'] ?? '',
        })
        response.end('ok')
      })
      const endpoint = await listen(server)
      try {
        const { vault, token } = await authorizeFixture(secret)
        const { response } = await vault.fetch(token, {
          url: `${endpoint}/plain`,
          headers: { 'X-Key': '{{secret}}' },
        })
        expect(response.statusText).toBe('OK')
        expect(response.headers.get('connection')).toBe('keep-alive')
        expect(response.headers.get('keep-alive')).toBe('timeout=5')
        expect(response.headers.get('access-control-allow-origin')).toBe('*')
        expect(response.headers.get('x-echo')).toBe('[REDACTED]')
        await expect(response.text()).resolves.toBe('ok')
      } finally {
        await close(server)
      }
    }
  })

  it('reports the request URL without a secret that spans the path and query', async () => {
    const secret = "a{b?c'd-SECRETTAIL"
    const paths: string[] = []
    const server = createServer((request, response) => {
      paths.push(request.url ?? '')
      response.end('ok')
    })
    const endpoint = await listen(server)
    try {
      const { vault, token } = await authorizeFixture(secret)
      const { response } = await vault.fetch(token, { url: `${endpoint}/{{secret}}` })
      expect(paths).toEqual(['/a%7Bb?c%27d-SECRETTAIL'])
      expect(response.url).toBe(`${endpoint}/[REDACTED]`)
      expect(response.url).not.toContain('SECRETTAIL')
      await expect(response.text()).resolves.toBe('ok')
    } finally {
      await close(server)
    }
  })

  it('redacts a padded secret after Fetch trims the echoed header value', async () => {
    const secret = '  synthetic-padded-credential\t'
    const server = createServer((_request, response) => {
      response.setHeader('X-Token', secret)
      response.end('ok')
    })
    const endpoint = await listen(server)
    try {
      const { vault, token } = await authorizeFixture(secret)
      const { response } = await vault.fetch(token, { url: `${endpoint}/plain` })
      expect(response.headers.get('x-token')).toBe('[REDACTED]')
    } finally {
      await close(server)
    }
  })

  it('returns a UTF-8 reason phrase that the Response constructor rejects', async () => {
    const server = createTcpServer((socket) => {
      socket.once('data', () => {
        socket.end(
          Buffer.from(
            'HTTP/1.1 200 Okay \u2713\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok',
            'utf8',
          ),
        )
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (address === null || typeof address === 'string') {
      throw new VaultError('Expected a loopback TCP server address')
    }
    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      const { response } = await vault.fetch(token, {
        url: `http://127.0.0.1:${String(address.port)}/`,
      })
      expect(response.status).toBe(200)
      expect(response.statusText.startsWith('Okay ')).toBe(true)
      expect(response.clone().statusText).toBe(response.statusText)
      await expect(response.text()).resolves.toBe('ok')
    } finally {
      const closed = once(server, 'close')
      server.close()
      await closed
    }
  })

  it('delegates a secret of 32 KB or more without failing after dispatch', async () => {
    const secret = `${'synthetic+/%? '.repeat(2400)}tail`
    expect(secret.length).toBeGreaterThan(32 * 1024)
    let received = ''
    const server = createServer((request, response) => {
      request.setEncoding('utf8')
      request.on('data', (chunk: string) => {
        received += chunk
      })
      request.on('end', () => {
        response.writeHead(200, { 'Content-Type': 'text/plain', 'X-Request-Id': 'req-1' })
        response.end('ok')
      })
    })
    const endpoint = await listen(server)
    try {
      const { vault, token } = await authorizeFixture(secret)
      const { response } = await vault.fetch(token, {
        url: `${endpoint}/upload`,
        method: 'POST',
        body: '{{secret}}',
      })
      expect(received).toBe(secret)
      expect(response.headers.get('x-request-id')).toBe('req-1')
      await expect(response.text()).resolves.toBe('ok')
    } finally {
      await close(server)
    }
  })

  it('clones the receiver when a delegated response clone method is borrowed', async () => {
    const server = createServer((_request, response) => {
      response.writeHead(201).end('delegated body')
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      const { response } = await vault.fetch(token, { url: `${endpoint}/?credential={{secret}}` })
      const receiver = new Response('receiver body', { status: 418, statusText: 'Receiver status' })

      const copy = response.clone.call(receiver)
      expect(copy.status).toBe(418)
      expect(copy.ok).toBe(false)
      expect(copy.statusText).toBe('Receiver status')
      await expect(copy.text()).resolves.toBe('receiver body')
      await expect(response.text()).resolves.toBe('delegated body')
    } finally {
      await close(server)
    }
  })

  it('locks the pre-clone stream and gives both responses independent body branches', async () => {
    const expected = 'body shared by native response clones'
    const server = createServer((_request, response) => {
      response.writeHead(200).end(expected)
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      const { response } = await vault.fetch(token, { url: `${endpoint}/?credential={{secret}}` })
      const previousBody = response.body
      if (previousBody === null) {
        throw new VaultError('Expected a response with a body')
      }

      const clone = response.clone()
      expect(previousBody.locked).toBe(true)
      expect(() => previousBody.getReader()).toThrow(TypeError)
      expect(response.body).not.toBe(previousBody)
      expect(response.bodyUsed).toBe(false)
      expect(clone.bodyUsed).toBe(false)
      await expect(Promise.all([response.text(), clone.text()])).resolves.toEqual([
        expected,
        expected,
      ])
    } finally {
      await close(server)
    }
  })

  it('keeps the native body readable across GC before the first read', async () => {
    const expected = 'body sent after the caller receives the response'
    let pending: ServerResponse | undefined
    const server = createServer((_request, response) => {
      pending = response
      response.writeHead(200, { 'Content-Length': Buffer.byteLength(expected) }).flushHeaders()
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      const { response } = await vault.fetch(token, { url: `${endpoint}/?credential={{secret}}` })
      if (pending === undefined) {
        throw new VaultError('Expected a response waiting to send its body')
      }
      await collectGarbage()
      expect(response.bodyUsed).toBe(false)
      expect(pending.destroyed).toBe(false)
      pending.end(expected)
      await expect(response.text()).resolves.toBe(expected)
    } finally {
      await close(server)
    }
  })

  it.each(['text', 'default reader', 'BYOB reader', 'pipeTo'])(
    'completes a pending %s operation when only its promise survives GC',
    async (mode) => {
      // A single-byte payload works for operations that promise just one chunk.
      const expected = 'x'
      let pending: ServerResponse | undefined
      const server = createServer((_request, response) => {
        pending = response
        response.writeHead(200, { 'Content-Length': Buffer.byteLength(expected) }).flushHeaders()
      })
      const endpoint = await listen(server)

      try {
        const { vault, token } = await authorizeFixture('synthetic credential')
        const startRead = (response: Response): Promise<string> => {
          if (mode === 'text') {
            return response.text()
          }
          const { body } = response
          if (body === null) {
            throw new VaultError('Expected a stalled response with a body')
          }
          if (mode === 'pipeTo') {
            const chunks: Uint8Array[] = []
            return body
              .pipeTo(
                new WritableStream({
                  write(chunk: Uint8Array): void {
                    chunks.push(chunk)
                  },
                }),
              )
              .then(() => Buffer.concat(chunks).toString())
          }
          const next =
            mode === 'BYOB reader'
              ? body.getReader({ mode: 'byob' }).read(new Uint8Array(Buffer.byteLength(expected)))
              : body.getReader().read()
          return next.then(({ done, value }) => {
            if (done || !(value instanceof Uint8Array)) {
              throw new VaultError('Expected a byte chunk from the pending read')
            }
            return new TextDecoder().decode(value)
          })
        }

        // Return only the operation. A response, stream, or reader held by the
        // test would conceal premature collection of the pending body graph.
        async function openRead(): Promise<{ operation: Promise<string> }> {
          const { response } = await vault.fetch(token, {
            url: `${endpoint}/?credential={{secret}}`,
          })
          return { operation: startRead(response) }
        }
        const { operation } = await openRead()
        if (pending === undefined) {
          throw new VaultError('Expected a response waiting to send its body')
        }
        await collectGarbage()
        expect(pending.destroyed).toBe(false)
        pending.end(expected)
        await expect(operation).resolves.toBe(expected)
      } finally {
        await close(server)
      }
    },
  )

  it.each(['instance', 'prototype'])(
    'closes a stalled connection after %s clones are collected',
    async (method) => {
      let pending: ServerResponse | undefined
      const server = createServer((_request, response) => {
        pending = response
        response.writeHead(200, { 'Content-Length': '4' }).flushHeaders()
      })
      const endpoint = await listen(server)

      try {
        const { vault, token } = await authorizeFixture('synthetic credential')
        // Leave both tee branches unread and outside the stack collecting them.
        async function abandonClones(): Promise<void> {
          const { response } = await vault.fetch(token, {
            url: `${endpoint}/?credential={{secret}}`,
          })
          if (method === 'prototype') {
            Response.prototype.clone.call(response)
          } else {
            response.clone()
          }
        }

        await abandonClones()
        await collectGarbage()
        expect(pending?.destroyed).toBe(true)
      } finally {
        await close(server)
      }
    },
  )

  it('cancels a stalled response after its ordinary clone is collected', async () => {
    let pending: ServerResponse | undefined
    const server = createServer((_request, response) => {
      pending = response
      response.writeHead(200, { 'Content-Length': '4' }).flushHeaders()
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      const { response } = await vault.fetch(token, { url: `${endpoint}/?credential={{secret}}` })
      // Cancellation of a tee branch waits until the other branch is released.
      response.clone()
      const body = response.body
      if (pending === undefined || body === null) {
        throw new VaultError('Expected a stalled response with an unread body')
      }
      // Collection can trigger a close before an explicit cancellation settles.
      const closed = once(pending, 'close', { signal: AbortSignal.timeout(1000) })
      await Promise.all([closed, collectGarbage().then(() => body.cancel())])
      expect(pending.destroyed).toBe(true)
    } finally {
      await close(server)
    }
  })

  it('releases the upstream stream after repeated ordinary clones are collected', async () => {
    // Use an idle byte stream to observe cancellation without socket teardown behavior.
    const cancel = vi.fn<() => void>()
    const transport = new Response(new ReadableStream({ type: 'bytes', cancel }))
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(transport)
    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      const { response } = await vault.fetch(token, { url: 'https://example.invalid/{{secret}}' })
      response.clone()
      response.clone().clone()
      const body = response.body
      if (body === null) {
        throw new VaultError('Expected an unread response body')
      }
      await collectGarbage()
      const settled = await Promise.race([
        body.cancel().then(() => true),
        setTimeout(1000, false, { ref: false }),
      ])
      expect(settled).toBe(true)
      expect(cancel).toHaveBeenCalledOnce()
    } finally {
      fetch.mockRestore()
    }
  })

  it('keeps a retained body readable after its ordinary-cloned response is collected', async () => {
    const expected = 'body owned by a retained stream and its sibling clone'
    let pending: ServerResponse | undefined
    const server = createServer((_request, response) => {
      pending = response
      response.writeHead(200, { 'Content-Length': Buffer.byteLength(expected) }).flushHeaders()
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture('synthetic credential')

      /** Retain the unlocked body and the clone without retaining the original response. */
      async function openBranches(): Promise<{
        body: ReadableStream<Uint8Array>
        clone: Response
        responseRef: WeakRef<Response>
      }> {
        const { response } = await vault.fetch(token, { url: `${endpoint}/?credential={{secret}}` })
        const clone = response.clone()
        if (response.body === null) {
          throw new VaultError('Expected the original response to keep its clone branch')
        }
        return { body: response.body, clone, responseRef: new WeakRef(response) }
      }

      const { body, clone, responseRef } = await openBranches()
      await collectGarbage()
      expect(responseRef.deref()).toBeUndefined()
      if (pending === undefined) {
        throw new VaultError('Expected a response waiting to send its body')
      }
      pending.end(expected)
      await expect(Promise.all([new Response(body).text(), clone.text()])).resolves.toEqual([
        expected,
        expected,
      ])
    } finally {
      await close(server)
    }
  })

  it('keeps a stalled body readable when only the native clone reader survives GC', async () => {
    const expected = 'body read through the retained reader'
    let pending: ServerResponse | undefined
    const server = createServer((_request, response) => {
      pending = response
      response.writeHead(200, { 'Content-Length': Buffer.byteLength(expected) }).flushHeaders()
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      // Keeping the reader is enough to own the stream, even after both Responses are gone.
      async function openCloneReader(): Promise<ReadableStreamDefaultReader<Uint8Array>> {
        const { response } = await vault.fetch(token, { url: `${endpoint}/?credential={{secret}}` })
        const body = Response.prototype.clone.call(response).body
        if (body === null) {
          throw new VaultError('Expected a native clone with a body')
        }
        return body.getReader()
      }

      const reader = await openCloneReader()
      const next = reader.read()
      await collectGarbage()
      if (pending === undefined) {
        throw new VaultError('Expected a response waiting to send its body')
      }
      expect(pending.destroyed).toBe(false)
      pending.end(expected)
      const decoder = new TextDecoder()
      let received = ''
      for (let chunk = await next; !chunk.done; chunk = await reader.read()) {
        received += decoder.decode(chunk.value, { stream: true })
      }
      expect(received + decoder.decode()).toBe(expected)
    } finally {
      await close(server)
    }
  })

  it('reports a partial BYOB element through the body reader', async () => {
    const server = createServer((_request, response) => {
      response.end('x')
    })
    const endpoint = await listen(server)

    try {
      const { vault, token } = await authorizeFixture('synthetic credential')
      const { response } = await vault.fetch(token, { url: `${endpoint}/?credential={{secret}}` })
      const reader = response.body?.getReader({ mode: 'byob' })
      if (reader === undefined) {
        throw new VaultError('Expected a response with a byte stream')
      }
      try {
        // One byte cannot fill a Uint16Array element. Only the read should reject.
        await expect(reader.read(new Uint16Array(8))).rejects.toThrow(TypeError)
        await setImmediate()
      } finally {
        reader.releaseLock()
      }
    } finally {
      await close(server)
    }
  })

  it.concurrent.each([599, 600, 700, 999])(
    'preserves transport status %i and its body',
    async (status) => {
      const expected = 'body for a status accepted by native Fetch'
      const server = createServer((request, response) => {
        const url = request.url ?? ''
        response.writeHead(status, url, { 'Content-Location': url }).end(expected)
      })
      const endpoint = await listen(server)

      try {
        const { vault, token } = await authorizeFixture('synthetic credential')
        const { response } = await vault.fetch(token, {
          url: `${endpoint}/result?credential={{secret}}`,
        })
        const clone = response.clone()
        const nativeClone = Response.prototype.clone.call(response)
        for (const result of [response, clone, clone.clone()]) {
          expect(result.status).toBe(status)
          expect(result.ok).toBe(false)
          expect(result.redirected).toBe(false)
          expect(result.url).toBe(`${endpoint}/result?credential=[REDACTED]`)
          expect(result.statusText).toBe('/result?credential=[REDACTED]')
          expect(result.headers.get('content-location')).toBe('/result?credential=[REDACTED]')
          await expect(result.text()).resolves.toBe(expected)
        }
        // A borrowed native clone sees only the constructed backing response:
        // its status is clamped into the constructor's range with the same `ok`,
        // and it has no URL. Redacted metadata and the body still carry over.
        expect(nativeClone.status).toBe(status <= 599 ? status : 500)
        expect(nativeClone.ok).toBe(false)
        expect(nativeClone.url).toBe('')
        expect(nativeClone.statusText).toBe('/result?credential=[REDACTED]')
        expect(nativeClone.headers.get('content-location')).toBe('/result?credential=[REDACTED]')
        await expect(nativeClone.text()).resolves.toBe(expected)
      } finally {
        await close(server)
      }
    },
  )
})

// Review follow-up on #460: these run against native Fetch (no mock), so a
// change in how undici validates headers or parses URLs is caught here.
describe('VaultKeeper.fetch request validation with native Fetch', () => {
  it('rejects an invalid secret header value with the fixed message before contacting the host', async () => {
    const secret = 'line1\nline2 \n'
    const { vault, token } = await authorizeFixture(secret)
    // Port 9 (discard) is never contacted: validation runs before dispatch.
    const url = 'http://127.0.0.1:9/'
    let caught: unknown
    try {
      await vault.fetch(token, { url, headers: { Authorization: 'Bearer {{secret}}' } })
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(FetchError)
    const message = caught instanceof Error ? caught.message : ''
    expect(message).toBe(
      `Fetch failed for ${url}: request header "Authorization" has an invalid name or value`,
    )
    expect(message).not.toContain('line1')
  })

  it('sends a secret with a trailing CRLF in the query and redacts its wire form', async () => {
    // Premise: the URL parser drops tab/CR/LF, so the wire form of the secret
    // differs from the injected value. `vaultkeeper store --raw` keeps a
    // final newline, so such secrets occur in practice.
    expect(new URL('http://127.0.0.1/a\nb\tc\rd').pathname).toBe('/abcd')

    const secret = 'sk-line1\nline2\r\n'
    const wire = 'sk-line1line2'
    let received: string | undefined
    const server = createServer((request, response) => {
      received = new URL(request.url ?? '/', 'http://localhost').searchParams.get('key') ?? ''
      // Reflect the wire form back in a header and the reason phrase.
      response.setHeader('X-Echo', `key=${received}`)
      response.statusMessage = `bad key ${received}`
      response.end('ok')
    })
    const endpoint = await listen(server)
    try {
      const { vault, token } = await authorizeFixture(secret)
      const { response } = await vault.fetch(token, { url: `${endpoint}/k?key={{secret}}` })
      expect(received).toBe(wire)
      expect(response.headers.get('X-Echo')).toBe('key=[REDACTED]')
      expect(response.statusText).toBe('bad key [REDACTED]')
      expect(await response.text()).toBe('ok')
    } finally {
      await close(server)
    }
  })

  it('sends a secret with backslashes in the path and redacts its slash wire form', async () => {
    // Premise: for http(s) the URL parser turns `\` in the path into `/`.
    expect(new URL('http://127.0.0.1/p/a\\b').pathname).toBe('/p/a/b')

    const secret = 'sk\\live\\abc123'
    const wire = 'sk/live/abc123'
    let received: string | undefined
    const server = createServer((request, response) => {
      received = request.url ?? ''
      // Reflect the path back in a header and the reason phrase.
      response.setHeader('X-Echo', `path=${received}`)
      response.statusMessage = `not found ${received}`
      response.statusCode = 404
      response.end('missing')
    })
    const endpoint = await listen(server)
    try {
      const { vault, token } = await authorizeFixture(secret)
      const { response } = await vault.fetch(token, { url: `${endpoint}/p/{{secret}}` })
      expect(received).toBe(`/p/${wire}`)
      expect(response.status).toBe(404)
      expect(response.headers.get('X-Echo')).toBe('path=/p/[REDACTED]')
      expect(response.statusText).toBe('not found /p/[REDACTED]')
      expect(await response.text()).toBe('missing')
    } finally {
      await close(server)
    }
  })
})
