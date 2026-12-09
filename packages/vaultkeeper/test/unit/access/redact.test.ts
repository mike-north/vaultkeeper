import { describe, it, expect } from 'vitest'
import { redactSecrets, REDACTED } from '../../../src/access/redact.js'

describe('redactSecrets', () => {
  it('replaces every occurrence of a single secret with [REDACTED]', () => {
    expect(redactSecrets('token=sk_live_abc and again sk_live_abc', ['sk_live_abc'])).toBe(
      `token=${REDACTED} and again ${REDACTED}`,
    )
  })

  it('redacts every value when multiple secrets are given', () => {
    const text = 'api=key123 db=pass456 mixed key123/pass456'
    expect(redactSecrets(text, ['key123', 'pass456'])).toBe(
      `api=${REDACTED} db=${REDACTED} mixed ${REDACTED}/${REDACTED}`,
    )
  })

  it('leaves text unchanged when no secret is present', () => {
    expect(redactSecrets('nothing to hide here', ['absent'])).toBe('nothing to hide here')
  })

  it('skips empty secret values (an empty string must not blank the text)', () => {
    // An empty string matches between every character; redacting it would
    // destroy the output. It must be treated as a no-op.
    expect(redactSecrets('hello world', [''])).toBe('hello world')
    expect(redactSecrets('a real real one', ['', 'real'])).toBe(`a ${REDACTED} ${REDACTED} one`)
  })

  it('skips whitespace-only secret values (must not blank ubiquitous whitespace)', () => {
    // A whitespace-only secret would match the spaces throughout the text and
    // shred it. It must be dropped like an empty string.
    expect(redactSecrets('a b c d', ['   '])).toBe('a b c d')
    expect(redactSecrets('tab\tsep', ['\t'])).toBe('tab\tsep')
  })

  // Regression (PR #195 review): when one secret is a prefix/substring of
  // another, redacting the shorter first leaves the longer secret's suffix
  // visible (e.g. "abc" before "abc123" -> "[REDACTED]123", leaking "123").
  // Redaction must sort longer-first so the longer value is fully masked, and
  // the outcome must not depend on the order the secrets are supplied in.
  it('fully redacts a longer secret even when a shorter one is its prefix (no suffix leak)', () => {
    const shortFirst = redactSecrets('key=abc123', ['abc', 'abc123'])
    const longFirst = redactSecrets('key=abc123', ['abc123', 'abc'])

    for (const result of [shortFirst, longFirst]) {
      expect(result).not.toContain('abc123')
      expect(result).not.toContain('123')
      expect(result).toBe(`key=${REDACTED}`)
    }
    // Order-independent.
    expect(shortFirst).toBe(longFirst)
  })

  it('redacts both a shared-prefix secret and its standalone shorter sibling', () => {
    // The shorter secret also appears on its own elsewhere; both the standalone
    // occurrence and the longer superstring must be masked, leaking neither raw
    // value nor the longer secret's suffix.
    const result = redactSecrets('a=abc b=abc123', ['abc', 'abc123'])
    expect(result).not.toContain('abc')
    expect(result).not.toContain('123')
    expect(result).toBe(`a=${REDACTED} b=${REDACTED}`)
  })

  it('uses a custom replacement token when provided', () => {
    expect(redactSecrets('my secret value', ['secret'], '***')).toBe('my *** value')
  })

  it('returns text unchanged for an empty secrets list', () => {
    expect(redactSecrets('untouched', [])).toBe('untouched')
  })

  it('exposes REDACTED as the default token', () => {
    expect(REDACTED).toBe('[REDACTED]')
  })

  // Regression guards for the literal-matching contract (PR #195 review).
  // replaceAll with a string pattern is spec-literal today, but redactSecrets
  // is a public shared API — a future refactor to RegExp-based replacement
  // would silently reintroduce metacharacter interpretation.
  it('matches secrets containing regex metacharacters literally', () => {
    const secret = 'a.b*c$1(x)[y]+?'
    expect(redactSecrets(`token=${secret};`, [secret])).toBe(`token=${REDACTED};`)
    // A near-miss that a regex interpretation of '.' or '*' would match:
    expect(redactSecrets('token=aXbbbc11xxyy;', [secret])).toBe('token=aXbbbc11xxyy;')
  })

  // '$&' in a replacement string re-expands to the matched substring — i.e.
  // the secret itself. The replacement must be inserted verbatim so a custom
  // token can never accidentally preserve what it was meant to erase.
  it('inserts the replacement literally — $-substitution patterns cannot re-expand the secret', () => {
    expect(redactSecrets('key=hunter2', ['hunter2'], '<$&>')).toBe('key=<$&>')
    expect(redactSecrets('key=hunter2', ['hunter2'], '$$ paid')).toBe('key=$$ paid')
    expect(redactSecrets('key=hunter2', ['hunter2'], "$'")).toBe("key=$'")
  })

  // Issue #460: a program that echoes a secret often strips its surrounding
  // whitespace first, so the trimmed forms must be masked too.
  describe('whitespace-trimmed forms (issue #460)', () => {
    const secret = '  line1\nline2 \n'

    it.each([
      ['trim()', secret.trim()],
      ['trimStart()', secret.trimStart()],
      ['trimEnd()', secret.trimEnd()],
    ])('redacts the %s form', (_label, form) => {
      const out = redactSecrets(`value=<${form}>`, [secret])
      expect(out).toBe(`value=<${REDACTED}>`)
      expect(out).not.toContain('line1')
      expect(out).not.toContain('line2')
    })

    it('redacts the exact secret whole before any shorter trimmed form', () => {
      expect(redactSecrets(`[${secret}]`, [secret])).toBe(`[${REDACTED}]`)
    })

    it('redacts a trailing-newline secret printed without its newline', () => {
      expect(redactSecrets('token: sk_synthetic.', ['sk_synthetic\n'])).toBe(`token: ${REDACTED}.`)
    })

    it('still skips whitespace-only secrets, whose trimmed forms are empty', () => {
      expect(redactSecrets('a \n b', [' \n '])).toBe('a \n b')
    })

    // Review follow-up: Python's str.strip() (U+001C-U+001F, U+0085) and
    // Rust's trim()/Go's TrimSpace (U+0085) strip characters that ECMAScript's
    // trim() keeps; NUL is added defensively.
    it.each([
      ['U+0085', 'tok-abc123\u0085'],
      ['U+001C', '\u001ctok-abc123'],
      ['U+001D', 'tok-abc123\u001d'],
      ['U+001E', '\u001etok-abc123'],
      ['U+001F', 'tok-abc123\u001f'],
      ['NUL', '\u0000tok-abc123\u0000'],
      ['mixed', ' \u0085\ntok-abc123\u001f\t'],
    ])('redacts the core of a secret edged with %s', (_label, secret) => {
      expect(redactSecrets('printed tok-abc123 here', [secret])).toBe(`printed ${REDACTED} here`)
    })
  })

  // Review follow-up: sequential replacement rescanned inserted replacement
  // text, so a short trimmed core matching part of "[REDACTED]" garbled it.
  describe('single pass', () => {
    it('never rescans replacement text', () => {
      expect(redactSecrets('x E\n and RED', [' E\n'])).toBe(`x${REDACTED} and R${REDACTED}D`)
    })

    it('never matches a secret inside a literal replacement', () => {
      expect(redactSecrets('a hunter2 b', ['hunter2', 'MASK'], '<MASK>')).toBe('a <MASK> b')
    })

    it('replaces overlapping matches of different secrets as one range', () => {
      expect(redactSecrets('xabcdefy', ['abcd', 'cdef'])).toBe(`x${REDACTED}y`)
    })

    it('keeps adjacent occurrences as separate replacements', () => {
      expect(redactSecrets('abcabc', ['abc'])).toBe(`${REDACTED}${REDACTED}`)
    })
  })
})
