/**
 * Redaction of delegated secrets from response metadata.
 *
 * A server can reflect an injected credential in its response headers, the
 * reason phrase, or (through the request URL) the response URL. Those values
 * reach the caller in a serialized form that may differ from the raw secret,
 * so redaction matches every form the transport or a server is likely to emit.
 */

import { Buffer } from 'node:buffer'
import { REDACTED } from './redact.js'

/** Base64 runs shorter than this are not matched on their own to avoid redacting ordinary text. */
const MIN_BASE64_FRAGMENT = 4

/** Collect serializations that the transport can produce for a URL component. */
function urlForms(secret: string): string[] {
  const forms: string[] = []
  const attempts: (() => string)[] = [
    () => encodeURIComponent(secret),
    () => encodeURI(secret),
    // application/x-www-form-urlencoded (spaces as `+`).
    () => new URLSearchParams([['', secret]]).toString().slice(1),
    () => new URL(`http://h/?${secret}`).search.slice(1),
    () => new URL(`http://h/${secret}`).pathname.slice(1),
    () => {
      const url = new URL('http://h/')
      url.password = secret
      return url.password
    },
    // Hostnames are lowercased and IDNA-encoded.
    () => new URL(`http://${secret}/`).hostname,
  ]
  for (const attempt of attempts) {
    try {
      forms.push(attempt())
    } catch {
      // The secret cannot appear in that URL component.
    }
  }
  return forms
}

/**
 * Base64 runs that encode the secret, including when it is embedded after
 * one or two other bytes (for example `user:secret` in Basic credentials).
 */
function base64Forms(bytes: Buffer): string[] {
  const forms: string[] = []
  const alphabets: readonly BufferEncoding[] = ['base64', 'base64url']
  for (const alphabet of alphabets) {
    forms.push(bytes.toString(alphabet))
    for (const offset of [0, 1, 2]) {
      const encoded = Buffer.concat([Buffer.alloc(offset), bytes]).toString(alphabet)
      // Keep only characters whose bits all come from the secret.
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

/** Every form of a secret that response metadata can carry. */
function secretForms(secret: string): string[] {
  const bytes = Buffer.from(secret, 'utf8')
  return [
    secret,
    // Fetch decodes header bytes as Latin-1, so UTF-8 text arrives byte-for-byte.
    bytes.toString('latin1'),
    ...urlForms(secret),
    ...base64Forms(bytes),
  ]
}

/** Escape a literal for use inside a Unicode-mode regular expression. */
function escapeLiteral(text: string): string {
  return text.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&')
}

/** Redacts secret forms from metadata text. */
export interface IMetadataRedactor {
  /** Replace every occurrence of a secret form with {@link REDACTED}. */
  redact(text: string): string
  /** Whether `text` contains any secret form. */
  matches(text: string): boolean
}

/**
 * Build a redactor for the given secrets. Matching is case-insensitive so that
 * lowercased hosts and percent-encoding hex case cannot bypass it. Empty and
 * whitespace-only values are ignored, as in `redactSecrets`.
 */
export function createMetadataRedactor(secrets: readonly string[]): IMetadataRedactor {
  const forms = [
    ...new Set(
      secrets.filter((secret) => secret.trim().length > 0).flatMap((secret) => secretForms(secret)),
    ),
  ]
    .filter((form) => form.trim().length > 0)
    // Longer forms first so a shorter overlapping form cannot leave a suffix visible.
    .sort((a, b) => b.length - a.length)

  if (forms.length === 0) {
    return { redact: (text) => text, matches: () => false }
  }
  const pattern = new RegExp(forms.map(escapeLiteral).join('|'), 'giu')
  return {
    redact: (text) => text.replace(pattern, () => REDACTED),
    matches: (text) => {
      pattern.lastIndex = 0
      const found = pattern.test(text)
      pattern.lastIndex = 0
      return found
    },
  }
}
