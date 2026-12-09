import { Transform } from 'node:stream'
import type { Readable, TransformCallback, Writable } from 'node:stream'
import { REDACTED } from 'vaultkeeper'

/**
 * Characters added to ECMAScript whitespace for the wider strip class, a
 * deliberate superset of what common runtimes strip: Python's `str.strip()`
 * also strips U+001C–U+001F and NEXT LINE U+0085, Rust's `trim()` and Go's
 * `strings.TrimSpace` strip U+0085 (not U+001C–U+001F), and NUL is included
 * defensively although none of them strips it.
 */
const EXTRA_STRIPPED = new Set([0x00, 0x1c, 0x1d, 0x1e, 0x1f, 0x85])

/** ECMAScript whitespace and line terminators (what `trim()` strips). */
const ECMASCRIPT_WHITESPACE = /^\s$/u

function isWideWhitespace(char: string): boolean {
  return EXTRA_STRIPPED.has(char.charCodeAt(0)) || ECMASCRIPT_WHITESPACE.test(char)
}

function wideTrim(text: string, start: boolean, end: boolean): string {
  let from = 0
  let to = text.length
  // Every wide-whitespace character is a single UTF-16 code unit.
  while (start && from < to && isWideWhitespace(text.charAt(from))) from++
  while (end && to > from && isWideWhitespace(text.charAt(to - 1))) to--
  return text.slice(from, to)
}

/**
 * The forms of `secret` that output redaction masks: the secret itself, its
 * `trim()`, `trimStart()`, and `trimEnd()` forms, and the same three forms
 * stripped with a wider class (ECMAScript whitespace plus NUL, U+001C–U+001F,
 * and U+0085), without duplicates or empty strings, longest first.
 *
 * A child process that echoes a secret often strips surrounding whitespace or
 * newlines first (Python, Rust, and Go strip some characters ECMAScript keeps;
 * the wider class is a deliberate superset of theirs),
 * so masking only the exact value would leave the trimmed value visible. A
 * secret whose stripped core is very short makes that core a pattern of its
 * own, which over-redacts broadly but fails safe.
 *
 * @internal
 */
export function redactionPatterns(secret: string): string[] {
  return [
    ...new Set([
      secret,
      secret.trimStart(),
      secret.trimEnd(),
      secret.trim(),
      wideTrim(secret, true, false),
      wideTrim(secret, false, true),
      wideTrim(secret, true, true),
    ]),
  ]
    .filter((pattern) => pattern.length > 0)
    .sort((a, b) => b.length - a.length)
}

/**
 * Pipe `source` to `destination`, masking every form of `secret` listed by
 * {@link redactionPatterns} with one multi-pattern {@link RedactingStream}, so
 * replacement text is never rescanned and a form split across chunk
 * boundaries is still masked.
 *
 * @internal
 */
export function pipeRedacted(
  source: Readable,
  destination: Writable,
  secret: string,
  replacement = REDACTED,
): void {
  source.pipe(new RedactingStream(redactionPatterns(secret), replacement)).pipe(destination)
}

/** The prefix (failure) table of `pattern` for suffix recognition. */
function prefixTable(pattern: Buffer): number[] {
  const table = Array.from({ length: pattern.length }, () => 0)
  let prefix = 0
  for (let i = 1; i < pattern.length; i++) {
    while (prefix > 0 && pattern[i] !== pattern[prefix]) {
      prefix = table[prefix - 1] ?? 0
    }
    if (pattern[i] === pattern[prefix]) prefix++
    table[i] = prefix
  }
  return table
}

/** Sort `[start, end)` ranges and merge overlapping ones. Adjacent ranges stay separate. */
function mergeRanges(ranges: [number, number][]): [number, number][] {
  ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1])
  const merged: [number, number][] = []
  for (const [start, end] of ranges) {
    const last = merged.at(-1)
    if (last !== undefined && start < last[1]) {
      last[1] = Math.max(last[1], end)
    } else {
      merged.push([start, end])
    }
  }
  return merged
}

/**
 * A Transform stream that replaces every occurrence of one or more secret
 * values with a replacement string in the piped output.
 *
 * All patterns are matched in a single pass over the input: occurrences of
 * every pattern are located in the original bytes, overlapping occurrences are
 * merged, and each merged range is replaced once, so replacement text is never
 * rescanned. Only the longest trailing prefix of any pattern (at most the
 * longest pattern's length minus one byte) is retained across chunk
 * boundaries, together with how many of its leading bytes a match ending in
 * it has already replaced, so a self-overlapping occurrence that starts there
 * extends that replacement instead of leaking. Chunked output equals the
 * whole-text result of `redactSecrets` for the same patterns.
 *
 * @internal
 */
export class RedactingStream extends Transform {
  readonly #patterns: { readonly bytes: Buffer; readonly table: number[] }[]
  readonly #longest: number
  readonly #replacement: Buffer
  #tail: Buffer
  /** Leading bytes of `#tail` already represented by a pushed replacement. */
  #covered = 0

  constructor(secret: string | readonly string[], replacement = REDACTED) {
    super()
    const sources = typeof secret === 'string' ? [secret] : secret
    this.#patterns = [...new Set(sources)]
      .filter((pattern) => pattern.length > 0)
      .map((pattern) => {
        const bytes = Buffer.alloc(Buffer.byteLength(pattern))
        bytes.write(pattern)
        // The prefix table bounds suffix recognition to linear time, even for
        // secrets with many overlapping prefixes.
        return { bytes, table: prefixTable(bytes) }
      })
    this.#longest = Math.max(0, ...this.#patterns.map(({ bytes }) => bytes.length))
    this.#replacement = Buffer.from(replacement)
    this.#tail = Buffer.alloc(0)
  }

  /** Length of the longest suffix of `bytes` that is a proper prefix of a pattern. */
  #partialLength(bytes: Buffer): number {
    let longest = 0
    const from = Math.max(0, bytes.length - (this.#longest - 1))
    for (const { bytes: pattern, table } of this.#patterns) {
      let prefix = 0
      for (let i = from; i < bytes.length; i++) {
        while (prefix > 0 && bytes[i] !== pattern[prefix]) {
          prefix = table[prefix - 1] ?? 0
        }
        if (bytes[i] === pattern[prefix]) prefix++
        if (prefix === pattern.length) prefix = table[prefix - 1] ?? 0
      }
      longest = Math.max(longest, prefix)
    }
    return longest
  }

  /**
   * Push `bytes` with every merged match replaced. The first `covered` bytes
   * of `bytes` (the start of the previous tail) belong to a range whose
   * replacement was already pushed: a match that starts inside them extends
   * that range without another replacement. Unless `final`, a trailing partial
   * match is kept as the new tail, together with how much of it is already
   * covered. Returns false if the stream was destroyed while pushing.
   */
  #redact(bytes: Buffer, covered: number, final: boolean): boolean {
    const ranges: [number, number][] = covered > 0 ? [[0, covered]] : []
    for (const { bytes: pattern } of this.#patterns) {
      for (let at = bytes.indexOf(pattern); at !== -1; at = bytes.indexOf(pattern, at + 1)) {
        ranges.push([at, at + pattern.length])
      }
    }
    const merged = mergeRanges(ranges)
    // The earliest start of a pattern occurrence that may continue in the
    // next chunk. Every occurrence starting before it is complete here.
    const boundary = final ? bytes.length : bytes.length - this.#partialLength(bytes)
    // How much of the new tail is covered by a range whose replacement is
    // pushed now (or was pushed before, for the carried-over range). Keeping
    // those bytes in the tail lets a longer occurrence that starts inside the
    // range, and ends in the next chunk, extend it instead of leaking.
    let coveredThrough = 0
    const emitted: [number, number, boolean][] = []
    for (const [start, end] of merged) {
      const carried = covered > 0 && start === 0
      // A match starting in the held-back tail is found again with the next
      // chunk, possibly as part of a longer pattern.
      if (start >= boundary && !carried) break
      emitted.push([start, Math.min(end, boundary), carried])
      if (end > boundary) {
        coveredThrough = end - boundary
        break
      }
    }
    this.#tail = Buffer.alloc(bytes.length - boundary)
    bytes.copy(this.#tail, 0, boundary)
    this.#covered = coveredThrough

    // Bound each downstream write without accumulating the entire redacted
    // output, including when replacements are much larger than the secret.
    const output = Buffer.alloc(16 * 1024)
    let used = 0
    const append = (source: Buffer): boolean => {
      let offset = 0
      while (offset < source.length) {
        const count = Math.min(output.length - used, source.length - offset)
        source.copy(output, used, offset, offset + count)
        used += count
        offset += count
        if (used === output.length) {
          this.push(Buffer.from(output))
          used = 0
          if (this.destroyed) return false
        }
      }
      return true
    }

    try {
      let cursor = 0
      for (const [start, end, carried] of emitted) {
        if (!append(bytes.subarray(cursor, start))) return false
        // The carried-over range's replacement was pushed with the last chunk.
        if (!carried && !append(this.#replacement)) return false
        cursor = end
      }
      if (!append(bytes.subarray(cursor, boundary))) return false
      if (used > 0) this.push(Buffer.from(output.subarray(0, used)))
      return true
    } finally {
      output.fill(0)
    }
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    if (this.#patterns.length === 0) {
      this.push(chunk)
      callback()
      return
    }

    // Keep raw input in private storage. Emitted chunks must survive cleanup.
    const bytes = Buffer.alloc(this.#tail.length + chunk.length)
    this.#tail.copy(bytes)
    chunk.copy(bytes, this.#tail.length)
    this.#tail.fill(0)
    try {
      this.#redact(bytes, this.#covered, false)
    } finally {
      bytes.fill(0)
    }
    callback()
  }

  override _flush(callback: TransformCallback): void {
    const tail = this.#tail
    const covered = this.#covered
    this.#tail = Buffer.alloc(0)
    this.#covered = 0
    try {
      if (tail.length > 0) this.#redact(tail, covered, true)
    } finally {
      tail.fill(0)
    }
    callback()
  }

  override _destroy(error: Error | null, callback: (error: Error | null) => void): void {
    for (const { bytes } of this.#patterns) bytes.fill(0)
    this.#tail.fill(0)
    callback(error)
  }
}
