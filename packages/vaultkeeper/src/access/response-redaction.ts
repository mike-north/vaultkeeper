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
 * - every form in this list is also built from the value's `trim()`,
 *   `trimStart()`, and `trimEnd()` forms and the same forms stripped with a
 *   wider class (adding NUL, U+001C–U+001F, and U+0085, a deliberate superset
 *   of what common runtimes strip; see `secretVariants`),
 *   because a server or client often strips surrounding whitespace and
 *   newlines before reflecting a value. A secret whose stripped core is very
 *   short over-redacts broadly, which fails safe;
 * - for a delegated fetch, the secret with tab, CR, and LF removed, that form
 *   with each `\` replaced by `/`, and each with C0 controls and spaces
 *   stripped from its ends, because the URL parser applies these before a
 *   URL-borne secret is sent (added by the caller). Other URL-parser rewrites,
 *   such as `.`/`..` path-segment resolution and host lowercasing, are not
 *   covered;
 * - any percent-encoding of the value (for example `encodeURIComponent`, form
 *   encoding with `+` for spaces, or a fully percent-encoded value), matched by
 *   decoding `%XX` escapes in the text; only the escape hex is case-insensitive.
 *   The other forms below are also matched after percent-decoding, so a
 *   URL-encoded base64, hex, or JSON form is covered;
 * - base64 and base64url, including a value embedded in Basic credentials;
 *   every base64-alphabet token is also decoded, and a token whose bytes
 *   contain the secret is redacted whole, so short secrets inside Basic
 *   credentials are covered at any alignment;
 * - an IDNA (punycode) hostname label whose Unicode form contains the secret,
 *   redacted as the whole label;
 * - lowercase and uppercase hex of the UTF-8 bytes;
 * - JSON string escapes.
 *
 * Every form encodes the whole secret. Truncated pieces are never matched, so
 * a partial match cannot corrupt unrelated text or reveal part of a secret.
 * Header values and the reason phrase are matched case-sensitively, so a
 * server that changes the letter case of a reflected secret (or of its
 * base64 form) is not covered; only header names are case-folded.
 * Temporary buffers holding secret bytes are zeroed after the forms are built.
 * A server that transforms or truncates the secret, or splits it across
 * headers, is not covered.
 *
 * Matching is a literal substring scan: secret material is never compiled into
 * a regular expression.
 */

import { Buffer } from 'node:buffer'
import { domainToUnicode } from 'node:url'
import { REDACTED, mergeRanges, secretVariants } from './redact.js'

/** Base64 runs shorter than this are not matched on their own to avoid redacting ordinary text. */
const MIN_BASE64_FRAGMENT = 4

/** HTTP optional whitespace that Fetch strips from header values. */
const HTTP_WHITESPACE = /^[\t ]+|[\t ]+$/g

/** The two hex digits of a `%XX` escape. */
const HEX_PAIR = /^[0-9A-Fa-f]{2}$/

/** Runs of base64/base64url alphabet characters, with optional padding. */
const BASE64_TOKEN = /[A-Za-z0-9+/_-]{2,}={0,2}/g

/** IDNA (punycode) hostname labels. */
const IDNA_LABEL = /xn--[A-Za-z0-9-]+/gi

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
      const padded = Buffer.concat([Buffer.alloc(offset), bytes])
      let encoded: string
      try {
        encoded = padded.toString(alphabet)
      } finally {
        padded.fill(0)
      }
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
  try {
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
      forms.push(trimmed, latin1Of(trimmed))
    }
    return forms
  } finally {
    bytes.fill(0)
  }
}

/** The UTF-8 bytes of `text` as one Latin-1 character per byte. */
function latin1Of(text: string): string {
  const bytes = Buffer.from(text, 'utf8')
  try {
    return bytes.toString('latin1')
  } finally {
    bytes.fill(0)
  }
}

/**
 * Byte forms (one Latin-1 character per byte) searched for inside decoded
 * base64 tokens: the secret and its HTTP-whitespace-trimmed value.
 */
function byteForms(secret: string): string[] {
  const trimmed = secret.replace(HTTP_WHITESPACE, '')
  return trimmed.length > 0 && trimmed !== secret
    ? [latin1Of(secret), latin1Of(trimmed)]
    : [latin1Of(secret)]
}

/**
 * Unicode forms searched for inside decoded IDNA labels. Hostname processing
 * lowercases and NFC-normalizes the text before punycode encoding.
 */
function labelForms(secret: string): string[] {
  const lower = secret.toLowerCase()
  return [secret, lower, lower.normalize('NFC')]
}

/**
 * Append the range of every base64 token whose decoded bytes contain a byte
 * form. Each token is decoded at all four start alignments, because the
 * token may begin with characters that are not part of the encoding (for
 * example a URL path before an encoded segment).
 */
function scanBase64Tokens(
  text: string,
  forms: readonly string[],
  found: [number, number][],
  view?: IDecodedView,
): void {
  const shortest = forms.at(-1)?.length
  if (shortest === undefined) {
    return
  }
  for (const match of text.matchAll(BASE64_TOKEN)) {
    const token = match[0]
    if (Math.floor((token.length * 3) / 4) < shortest) {
      continue
    }
    const hit = [0, 1, 2, 3].some((shift) => {
      const bytes = Buffer.from(token.slice(shift), 'base64')
      try {
        const decoded = bytes.toString('latin1')
        return forms.some((form) => decoded.includes(form))
      } finally {
        bytes.fill(0)
      }
    })
    if (hit) {
      found.push(sourceRange(match.index, match.index + token.length, view))
    }
  }
}

/** Append the range of every IDNA label whose Unicode form contains a label form. */
function scanIdnaLabels(text: string, forms: readonly string[], found: [number, number][]): void {
  if (forms.length === 0) {
    return
  }
  for (const match of text.matchAll(IDNA_LABEL)) {
    const label = match[0]
    const decoded = domainToUnicode(label.toLowerCase())
    if (decoded.length > 0 && forms.some((form) => decoded.includes(form))) {
      found.push([match.index, match.index + label.length])
    }
  }
}

/**
 * Whole-secret forms matched against the percent-decoded byte view of the text
 * (see {@link decodedView}), each given as one Latin-1 character per byte.
 */
function decodedForms(secret: string): string[] {
  const latin1 = latin1Of(secret)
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
 * has neither an escape nor a form-encoded `+`, because the view would then
 * add nothing to the exact scan.
 */
function decodedView(text: string): IDecodedView | undefined {
  if (!text.includes('%') && !text.includes('+')) {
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

/** A search form and its smallest period, used to skip impossible match starts. */
interface IForm {
  readonly text: string
  /**
   * The smallest `p` such that `text[i] === text[i + p]` for every valid `i`.
   * A second occurrence can start no sooner than `p` after the previous one.
   */
  readonly period: number
}

/** The smallest period of `text`, from the Knuth-Morris-Pratt failure function. */
function smallestPeriod(text: string): number {
  const failure: number[] = [0]
  let k = 0
  for (let index = 1; index < text.length; index++) {
    while (k > 0 && text.charCodeAt(index) !== text.charCodeAt(k)) {
      k = failure[k - 1] ?? 0
    }
    if (text.charCodeAt(index) === text.charCodeAt(k)) {
      k++
    }
    failure.push(k)
  }
  return text.length - (failure.at(-1) ?? 0)
}

/** Map a `[start, end)` range in `view.text` back to source-text offsets. */
function sourceRange(start: number, end: number, view?: IDecodedView): [number, number] {
  return view === undefined
    ? [start, end]
    : [view.starts.at(start) ?? start, view.ends.at(end - 1) ?? end]
}

/**
 * Append `[start, end)` source offsets covering every occurrence of each form
 * in `text`, including overlapping occurrences. Runs of overlapping
 * occurrences are found in linear time: occurrences overlapping a match can
 * only start at multiples of the form's smallest period, so the text is
 * extended along that period instead of re-searched at every offset.
 */
function scan(
  text: string,
  forms: readonly IForm[],
  found: [number, number][],
  view?: IDecodedView,
): void {
  for (const { text: form, period } of forms) {
    if (form.length > text.length) {
      continue
    }
    let at = text.indexOf(form)
    while (at !== -1) {
      // Extend the run in which the text repeats with the form's period.
      let runEnd = at + form.length
      while (runEnd < text.length && text.charCodeAt(runEnd) === text.charCodeAt(runEnd - period)) {
        runEnd++
      }
      // The last occurrence that fits wholly in the run.
      const last = at + Math.floor((runEnd - at - form.length) / period) * period
      found.push(sourceRange(at, last + form.length, view))
      at = text.indexOf(form, last + period)
    }
  }
}

/** Drop duplicate and blank forms and order the rest longest-first. */
function normalizeForms(forms: readonly string[]): string[] {
  return [...new Set(forms)]
    .filter((form) => form.trim().length > 0)
    .sort((a, b) => b.length - a.length)
}

/** Attach each form's smallest period for {@link scan}. */
function withPeriods(forms: readonly string[]): IForm[] {
  return forms.map((text) => ({ text, period: smallestPeriod(text) }))
}

/**
 * Redacts secret forms from metadata text.
 *
 * @internal
 */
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
 * ignored, as in `redactSecrets`, and each secret's whitespace-trimmed forms
 * are redacted as secrets of their own. Every form is computed here, so a
 * caller can build the redactor before dispatching a request.
 *
 * @internal
 */
export function createMetadataRedactor(secrets: readonly string[]): IMetadataRedactor {
  const usable = [
    ...new Set(secrets.filter((secret) => secret.trim().length > 0).flatMap(secretVariants)),
  ]
  const exactText = normalizeForms(usable.flatMap(exactForms))
  // The decoded view holds one Latin-1 character per byte, so every exact
  // form is also searched there as its UTF-8 bytes (a percent-encoded base64,
  // hex, or JSON form decodes to the plain form).
  const decodedText = normalizeForms([...usable.flatMap(decodedForms), ...exactText.map(latin1Of)])
  const exact = withPeriods(exactText)
  const decoded = withPeriods(decodedText)
  const foldedExact = withPeriods(normalizeForms(exactText.map((form) => form.toLowerCase())))
  const foldedDecoded = withPeriods(normalizeForms(decodedText.map((form) => form.toLowerCase())))
  const bytes = normalizeForms(usable.flatMap(byteForms))
  const labels = normalizeForms(usable.flatMap(labelForms))

  const find = (text: string, fold: boolean): [number, number][] => {
    const found: [number, number][] = []
    scan(fold ? text.toLowerCase() : text, fold ? foldedExact : exact, found)
    scanBase64Tokens(text, bytes, found)
    const view = decodedView(text)
    if (view !== undefined) {
      scan(fold ? view.text.toLowerCase() : view.text, fold ? foldedDecoded : decoded, found, view)
      scanBase64Tokens(view.text, bytes, found, view)
    }
    scanIdnaLabels(text, labels, found)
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
