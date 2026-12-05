/**
 * Best-effort redaction of delegated secrets from response metadata.
 *
 * A server can reflect an injected credential in its response headers or the
 * reason phrase. Those values reach the caller in a serialized form that may
 * differ from the raw secret, so redaction matches a fixed list of whole-secret
 * encodings:
 *
 * - the raw value, its UTF-8 bytes decoded as Latin-1 (how Fetch decodes
 *   header bytes), and the value with leading/trailing HTTP whitespace trimmed
 *   (Fetch trims header values);
 * - any percent-encoding of the value (for example `encodeURIComponent`, form
 *   encoding with `+` for spaces, or a fully percent-encoded value), matched by
 *   decoding `%XX` escapes in the text; only the escape hex is case-insensitive;
 * - base64 and base64url, including a value embedded in Basic credentials;
 * - lowercase and uppercase hex of the UTF-8 bytes;
 * - JSON string escapes.
 *
 * Every form encodes the whole secret. Truncated pieces are never matched, so
 * a partial match cannot corrupt unrelated text or reveal part of a secret.
 * A server that transforms or truncates the secret, or splits it across
 * headers, is not covered.
 *
 * Matching is a literal substring scan: secret material is never compiled into
 * a regular expression.
 */

import { Buffer } from 'node:buffer'
import { domainToUnicode } from 'node:url'
import { REDACTED } from './redact.js'

/** Base64 runs shorter than this are not matched on their own to avoid redacting ordinary text. */
const MIN_BASE64_FRAGMENT = 4

/** HTTP optional whitespace that Fetch strips from header values. */
const HTTP_WHITESPACE = /^[\t ]+|[\t ]+$/g

/** The two hex digits of a `%XX` escape. */
const HEX_PAIR = /^[0-9A-Fa-f]{2}$/

/** UTF-16 code units that JSON encoders may escape as `\uXXXX`. */
const NON_PRINTABLE_ASCII = /[^\x20-\x7e]/g

/**
 * Base64 runs that encode the secret, including when it is embedded after
 * one or two other bytes (for example `user:secret` in Basic credentials).
 * Characters whose bits mix in neighbouring bytes are excluded.
 */
function base64Forms(bytes: Buffer): string[] {
  const forms: string[] = []
  const alphabets: readonly BufferEncoding[] = ['base64', 'base64url']
  for (const alphabet of alphabets) {
    forms.push(bytes.toString(alphabet))
    for (const offset of [0, 1, 2]) {
      const encoded = Buffer.concat([Buffer.alloc(offset), bytes]).toString(alphabet)
      const start = Math.ceil((offset * 8) / 6)
      const end = Math.floor(((offset + bytes.length) * 8) / 6)
      const core = encoded.slice(start, end)
      if (core.length >= MIN_BASE64_FRAGMENT) {
        forms.push(core)
      }
    }
  }
  return forms
}

/** JSON string-literal escapes of the secret (without the surrounding quotes). */
function jsonForms(secret: string): string[] {
  const standard = JSON.stringify(secret).slice(1, -1)
  const escapeUnits = (text: string, upper: boolean): string =>
    text.replace(NON_PRINTABLE_ASCII, (unit) => {
      const hex = unit.charCodeAt(0).toString(16).padStart(4, '0')
      return `\\u${upper ? hex.toUpperCase() : hex}`
    })
  // Some encoders also escape `/`, and ASCII-only encoders escape the rest.
  return [standard, standard.replaceAll('/', '\\/')].flatMap((text) => [
    text,
    escapeUnits(text, false),
    escapeUnits(text, true),
  ])
}

/** An IDNA (punycode) hostname that decodes back to exactly the secret. */
function hostnameForms(secret: string): string[] {
  try {
    const { hostname } = new URL(`http://${secret}/`)
    return hostname !== secret && domainToUnicode(hostname) === secret ? [hostname] : []
  } catch {
    return []
  }
}

/** Whole-secret forms that appear verbatim in metadata text. */
function exactForms(secret: string): string[] {
  const bytes = Buffer.from(secret, 'utf8')
  const hex = bytes.toString('hex')
  const forms = [
    secret,
    // Fetch decodes header bytes as Latin-1, so UTF-8 text arrives byte-for-byte.
    bytes.toString('latin1'),
    ...base64Forms(bytes),
    hex,
    hex.toUpperCase(),
    ...jsonForms(secret),
    ...hostnameForms(secret),
  ]
  const trimmed = secret.replace(HTTP_WHITESPACE, '')
  if (trimmed !== secret && trimmed.length > 0) {
    forms.push(trimmed, Buffer.from(trimmed, 'utf8').toString('latin1'))
  }
  return forms
}

/**
 * Whole-secret forms matched against the percent-decoded byte view of the text
 * (see {@link decodedView}), each given as one Latin-1 character per byte.
 */
function decodedForms(secret: string): string[] {
  const latin1 = Buffer.from(secret, 'utf8').toString('latin1')
  // application/x-www-form-urlencoded writes spaces as `+`.
  return latin1.includes(' ') ? [latin1, latin1.replaceAll(' ', '+')] : [latin1]
}

/** A byte view of text with `%XX` escapes decoded, mapped back to text offsets. */
interface IDecodedView {
  /** One Latin-1 character per decoded byte. */
  readonly text: string
  /** Start offset in the source text of each decoded byte. */
  readonly starts: readonly number[]
  /** End offset in the source text of each decoded byte. */
  readonly ends: readonly number[]
}

/**
 * Decode every `%XX` escape (hex in either case) to its byte. Other characters
 * up to U+00FF stand for themselves, as in Latin-1-decoded header text; wider
 * characters contribute their UTF-8 bytes. Returns `undefined` when the text
 * has no escape, because the view would then add nothing to the exact scan.
 */
function decodedView(text: string): IDecodedView | undefined {
  if (!text.includes('%')) {
    return undefined
  }
  const chars: string[] = []
  const starts: number[] = []
  const ends: number[] = []
  const push = (byte: number, start: number, end: number): void => {
    chars.push(String.fromCharCode(byte))
    starts.push(start)
    ends.push(end)
  }
  let index = 0
  while (index < text.length) {
    const code = text.charCodeAt(index)
    const pair = text.slice(index + 1, index + 3)
    if (code === 0x25 && HEX_PAIR.test(pair)) {
      push(Number.parseInt(pair, 16), index, index + 3)
      index += 3
    } else if (code <= 0xff) {
      push(code, index, index + 1)
      index += 1
    } else {
      const codePoint = text.codePointAt(index) ?? code
      const width = codePoint > 0xffff ? 2 : 1
      for (const byte of Buffer.from(String.fromCodePoint(codePoint), 'utf8')) {
        push(byte, index, index + width)
      }
      index += width
    }
  }
  return { text: chars.join(''), starts, ends }
}

/** Append `[start, end)` source offsets for every occurrence of each form in `text`. */
function scan(
  text: string,
  forms: readonly string[],
  found: [number, number][],
  view?: IDecodedView,
): void {
  for (const form of forms) {
    if (form.length > text.length) {
      continue
    }
    let at = text.indexOf(form)
    while (at !== -1) {
      const end = at + form.length
      found.push(
        view === undefined ? [at, end] : [view.starts.at(at) ?? at, view.ends.at(end - 1) ?? end],
      )
      at = text.indexOf(form, at + 1)
    }
  }
}

/** Merge overlapping ranges so overlapping forms become a single redaction. */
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

/** Drop duplicate and blank forms and order the rest longest-first. */
function normalizeForms(forms: readonly string[]): string[] {
  return [...new Set(forms)]
    .filter((form) => form.trim().length > 0)
    .sort((a, b) => b.length - a.length)
}

/** Redacts secret forms from metadata text. */
export interface IMetadataRedactor {
  /** Replace every occurrence of a secret form with {@link REDACTED}. */
  redact(text: string): string
  /**
   * Whether a header name contains a secret form. Header names are
   * case-insensitive, so this comparison is case-folded.
   */
  matchesName(name: string): boolean
}

/**
 * Build a redactor for the given secrets. Empty and whitespace-only values are
 * ignored, as in `redactSecrets`. Every form is computed here, so a caller can
 * build the redactor before dispatching a request.
 */
export function createMetadataRedactor(secrets: readonly string[]): IMetadataRedactor {
  const usable = secrets.filter((secret) => secret.trim().length > 0)
  const exact = normalizeForms(usable.flatMap(exactForms))
  const decoded = normalizeForms(usable.flatMap(decodedForms))
  const foldedExact = normalizeForms(exact.map((form) => form.toLowerCase()))
  const foldedDecoded = normalizeForms(decoded.map((form) => form.toLowerCase()))

  const find = (text: string, fold: boolean): [number, number][] => {
    const found: [number, number][] = []
    scan(fold ? text.toLowerCase() : text, fold ? foldedExact : exact, found)
    const view = decodedView(text)
    if (view !== undefined) {
      scan(fold ? view.text.toLowerCase() : view.text, fold ? foldedDecoded : decoded, found, view)
    }
    return found
  }

  return {
    redact: (text) => {
      const found = usable.length === 0 ? [] : find(text, false)
      if (found.length === 0) {
        return text
      }
      let out = ''
      let cursor = 0
      for (const [start, end] of mergeRanges(found)) {
        out += text.slice(cursor, start) + REDACTED
        cursor = end
      }
      return out + text.slice(cursor)
    },
    matchesName: (name) => usable.length > 0 && find(name, true).length > 0,
  }
}
