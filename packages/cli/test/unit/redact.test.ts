import { describe, it, expect } from 'vitest'
import { PassThrough } from 'node:stream'
import { RedactingStream, pipeRedacted, redactionPatterns } from '../../src/redact.js'

async function collectStream(stream: RedactingStream, chunks: Buffer[]): Promise<string> {
  return (await collectBytes(stream, chunks)).toString('utf8')
}

function collectBytes(stream: RedactingStream, chunks: Buffer[]): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const result: Buffer[] = []
    stream.on('data', (chunk: Buffer) => {
      result.push(chunk)
    })
    stream.on('end', () => {
      resolve(Buffer.concat(result))
    })
    stream.on('error', reject)
    for (const chunk of chunks) {
      stream.write(chunk)
    }
    stream.end()
  })
}

describe('RedactingStream', () => {
  it('should redact a secret in a single chunk', async () => {
    const stream = new RedactingStream('my-secret-value')
    const result = await collectStream(stream, [Buffer.from('The key is my-secret-value here')])
    expect(result).toBe('The key is [REDACTED] here')
  })

  it('should redact a secret split across two chunks', async () => {
    const secret = 'my-secret-value'
    const stream = new RedactingStream(secret)
    const result = await collectStream(stream, [
      Buffer.from('The key is my-secr'),
      Buffer.from('et-value here'),
    ])
    expect(result).toBe('The key is [REDACTED] here')
  })

  it('should redact multiple occurrences in one chunk', async () => {
    const stream = new RedactingStream('abc')
    const result = await collectStream(stream, [Buffer.from('xabcyabcz')])
    expect(result).toBe('x[REDACTED]y[REDACTED]z')
  })

  it('should pass through unchanged when secret is empty', async () => {
    const stream = new RedactingStream('')
    const result = await collectStream(stream, [Buffer.from('hello world')])
    expect(result).toBe('hello world')
  })

  it('should pass through data that does not contain the secret', async () => {
    const stream = new RedactingStream('not-present')
    const result = await collectStream(stream, [Buffer.from('hello world')])
    expect(result).toBe('hello world')
  })

  it('should use custom replacement string', async () => {
    const stream = new RedactingStream('secret', '***')
    const result = await collectStream(stream, [Buffer.from('my secret value')])
    expect(result).toBe('my *** value')
  })

  it('should handle secret at the very end of output', async () => {
    const stream = new RedactingStream('end')
    const result = await collectStream(stream, [Buffer.from('the end')])
    expect(result).toBe('the [REDACTED]')
  })

  it('should handle secret at the very start of output', async () => {
    const stream = new RedactingStream('start')
    const result = await collectStream(stream, [Buffer.from('starting')])
    expect(result).toBe('[REDACTED]ing')
  })

  it('preserves multibyte output split across writes', async () => {
    const bytes = Buffer.from('before 🔐 after')
    const result = await collectBytes(new RedactingStream('secret'), [
      bytes.subarray(0, 9),
      bytes.subarray(9),
    ])
    expect(result).toEqual(bytes)
  })

  it('preserves nonmatching bytes exactly', async () => {
    const bytes = Buffer.from([0xff, 0xfe, 0x00, 0x61, 0x80])
    const result = await collectBytes(new RedactingStream('secret'), [bytes])
    expect(result).toEqual(bytes)
  })

  it('redacts a multibyte secret split at every byte boundary', async () => {
    const secret = '🔐é'
    const input = Buffer.from(`a ${secret}${secret} b`)
    for (let split = 1; split < input.length; split++) {
      const result = await collectStream(new RedactingStream(secret), [
        input.subarray(0, split),
        input.subarray(split),
      ])
      expect(result).toBe('a [REDACTED][REDACTED] b')
    }
  })

  it('does not scan a literal replacement for more matches on a later write', async () => {
    const result = await collectStream(new RedactingStream('abc', '[$&]ab'), [
      Buffer.from('abc'),
      Buffer.from('c more'),
    ])
    expect(result).toBe('[$&]abc more')
  })

  it('emits output before EOF for a one-byte secret', () => {
    const stream = new RedactingStream('x')
    const output: Buffer[] = []
    stream.on('data', (chunk: Buffer) => output.push(chunk))

    stream.write(Buffer.from('progress x'))

    expect(Buffer.concat(output).toString()).toBe('progress [REDACTED]')
    stream.end()
  })

  it('emits an unrelated prompt before EOF with a multibyte secret', () => {
    const stream = new RedactingStream('🔐')
    const output: Buffer[] = []
    stream.on('data', (chunk: Buffer) => output.push(chunk))
    stream.write(Buffer.from('> '))
    expect(Buffer.concat(output).toString()).toBe('> ')
    stream.end()
  })

  it('batches dense matches while delivering output before EOF', () => {
    const stream = new RedactingStream('xy')
    const output: Buffer[] = []
    stream.on('data', (chunk: Buffer) => output.push(chunk))
    stream.write(Buffer.from('xy'.repeat(32768)))
    expect(Buffer.concat(output).toString()).toBe('[REDACTED]'.repeat(32768))
    expect(output.length).toBeLessThanOrEqual(32)
    stream.end()
  })
})

// Issue #460: a child that strips surrounding whitespace before printing the
// secret must not leak the trimmed value through `vaultkeeper exec`.
describe('pipeRedacted', () => {
  function pipeChunks(secret: string, chunks: string[]): Promise<string> {
    return new Promise((resolve, reject) => {
      const source = new PassThrough()
      const destination = new PassThrough()
      const result: Buffer[] = []
      destination.on('data', (chunk: Buffer) => {
        result.push(chunk)
      })
      destination.on('end', () => {
        resolve(Buffer.concat(result).toString('utf8'))
      })
      destination.on('error', reject)
      pipeRedacted(source, destination, secret)
      for (const chunk of chunks) {
        source.write(chunk)
      }
      source.end()
    })
  }

  const secret = ' \nsk_synthetic\nline2 \n'

  it.each([
    ['trim()', secret.trim()],
    ['trimStart()', secret.trimStart()],
    ['trimEnd()', secret.trimEnd()],
    ['exact', secret],
  ])('redacts the %s form of the secret', async (_label, form) => {
    const out = await pipeChunks(secret, [`got <${form}>\n`])
    expect(out).toBe('got <[REDACTED]>\n')
  })

  it('redacts a trimmed form split across chunk boundaries', async () => {
    const out = await pipeChunks(secret, ['got <sk_syn', 'thetic\nli', 'ne2> done'])
    expect(out).toBe('got <[REDACTED]> done')
    expect(out).not.toContain('sk_synthetic')
  })

  it('passes unrelated output through unchanged', async () => {
    expect(await pipeChunks(secret, ['a\n', ' b \n'])).toBe('a\n b \n')
  })

  // Review follow-up on #460: Python's str.strip() (and Rust/Go) strip U+0085
  // and U+001C-U+001F, which ECMAScript's trim() keeps.
  it.each([
    ['U+0085', 'tok-abc123\u0085'],
    ['U+001C', '\u001ctok-abc123'],
    ['U+001F', 'tok-abc123\u001f'],
    ['NUL', 'tok-abc123\u0000'],
  ])('redacts the core of a secret edged with %s', async (_label, edged) => {
    const out = await pipeChunks(edged, ['got <tok-abc', '123>\n'])
    expect(out).toBe('got <[REDACTED]>\n')
  })

  // Review follow-up on #460: a chain of per-pattern streams rescanned the
  // replacement text, so a short trimmed core matching part of "[REDACTED]"
  // garbled an earlier replacement.
  it('never rescans replacement text', async () => {
    const out = await pipeChunks(' E\n', ['x E\n and RED'])
    expect(out).toBe('x[REDACTED] and R[REDACTED]D')
  })

  it('redacts a longer form split across chunks when a shorter form completes first', async () => {
    // "tok" completes in the first chunk, but the longer exact form may still
    // follow, so it is held back and masked whole.
    const out = await pipeChunks('tok\u0085', ['a tok', '\u0085 b'])
    expect(out).toBe('a [REDACTED] b')
    expect(await pipeChunks('tok\u0085', ['a tok', ' b'])).toBe('a [REDACTED] b')
  })
})

describe('RedactingStream (multiple patterns)', () => {
  it('replaces overlapping matches of different patterns as one range', async () => {
    const stream = new RedactingStream(['abcd', 'cdef'])
    expect(await collectStream(stream, [Buffer.from('xabcdefy')])).toBe('x[REDACTED]y')
  })

  it('masks every pattern at every chunk split', async () => {
    const text = 'pre longsecret mid short post'
    for (let split = 0; split <= text.length; split++) {
      const stream = new RedactingStream(['longsecret', 'short'])
      const out = await collectStream(stream, [
        Buffer.from(text.slice(0, split)),
        Buffer.from(text.slice(split)),
      ])
      expect(out).toBe('pre [REDACTED] mid [REDACTED] post')
    }
  })
})

describe('redactionPatterns', () => {
  it('lists the secret and its trimmed forms longest first, without duplicates', () => {
    expect(redactionPatterns(' ab\n')).toEqual([' ab\n', 'ab\n', ' ab', 'ab'])
    expect(redactionPatterns('ab')).toEqual(['ab'])
  })

  it('adds forms stripped with the wider whitespace class', () => {
    expect(redactionPatterns('\u001ctok\u0085')).toEqual([
      '\u001ctok\u0085',
      'tok\u0085',
      '\u001ctok',
      'tok',
    ])
  })

  it('keeps a whitespace-only secret but never an empty pattern', () => {
    expect(redactionPatterns(' \n')).toEqual([' \n'])
    expect(redactionPatterns('')).toEqual([])
  })
})
