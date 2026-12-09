/**
 * Delegated HTTP fetch access pattern.
 *
 * Replaces `{{secret}}` or `{{secret:name}}` placeholders in the request
 * URL, headers, and body with actual secret values for the initial request.
 * Dispatch requires a live capability and covers only that destination.
 * The returned response keeps the body stream, status, and response headers.
 * Known encodings of each secret in header values and the reason phrase are
 * redacted on a best-effort basis; headers whose names contain a secret are
 * dropped. The URL is rebuilt from the request template with each placeholder
 * shown as `[REDACTED]`. The body is not redacted.
 */

import type { FetchRequest } from '../types.js'
import { FetchError } from '../errors.js'
import { detachBody, replaceDetachedBody, splitDetachedBody } from './detached-body.js'
import { createMetadataRedactor } from './response-redaction.js'
import type { IMetadataRedactor } from './response-redaction.js'
import { resolvePlaceholders, resolvePlaceholdersInRecord } from './placeholder.js'
import { REDACTED } from './redact.js'

/**
 * Remove any secret material from an underlying error's text before it is
 * surfaced in a thrown message. Network/DNS/TLS errors routinely embed the
 * requested (placeholder-resolved) URL in their own message — e.g.
 * `getaddrinfo ENOTFOUND host-containing-secret` — so the resolved URL is
 * first replaced with its template, then every secret form is redacted by
 * the metadata redactor. The redactor merges overlapping matches, so a secret
 * that is a substring of another cannot leave part of the longer one visible,
 * and it ignores whitespace-only secrets. Uses literal `split`/`join` (not
 * regex) so the URL is never interpreted as a pattern.
 */
function redactSecretMaterial(
  detail: string,
  resolvedUrl: string,
  urlTemplate: string,
  redactor: IMetadataRedactor,
): string {
  const out = resolvedUrl === urlTemplate ? detail : detail.split(resolvedUrl).join(urlTemplate)
  return redactor.redact(out)
}

/**
 * Metadata that the Response constructor cannot carry, kept for instance
 * cloning and body parsing. Only this module can read it: it lives in a
 * module-private `WeakMap`, never on the response or in an error message.
 */
interface IDetachedMetadata {
  readonly status: number
  readonly redirected: boolean
  readonly url: string
  readonly statusText: string
  /**
   * The transport's original `Content-Type`, present only when redaction
   * changed or dropped it. Redacting a secret out of a multipart boundary or
   * a media type (for example a secret `form` inside
   * `application/x-www-form-urlencoded`) would make the unchanged body
   * unparseable, so `formData()` parses with this value. It may contain the
   * secret, so it is never exposed: `headers` and `blob().type` derive only
   * from the redacted value, and `formData()` failures use a fixed message.
   */
  readonly contentType?: string
}

/** Metadata associated with each detached response for instance cloning and body parsing. */
const detachedMetadata = new WeakMap<Response, IDetachedMetadata>()

/**
 * Find the writable body slot on an already-detached, symbol-backed Undici
 * response. Older native clones register live streams for cancellation when a
 * Response is collected or keep an extra tee branch alive. Updating the known
 * slot lets the detached streams own cleanup on those versions.
 */
function legacyBodySlot(response: Response, body: ReadableStream<Uint8Array>): object | undefined {
  const key = Object.getOwnPropertySymbols(response).find(
    (symbol) => symbol.description === 'state',
  )
  if (key === undefined || !Object.hasOwn(new Response(), key)) {
    return undefined
  }
  const state: unknown = Object.getOwnPropertyDescriptor(response, key)?.value
  if (typeof state !== 'object' || state === null || !('body' in state)) {
    return undefined
  }
  const slot = state.body
  if (typeof slot !== 'object' || slot === null) {
    return undefined
  }
  const descriptor = Object.getOwnPropertyDescriptor(slot, 'stream')
  return descriptor?.writable === true && descriptor.value === body ? slot : undefined
}

/** Clone the receiver's own body and metadata, even when the method is borrowed. */
function clone(this: Response): Response {
  const metadata = detachedMetadata.get(this)
  if (metadata === undefined) {
    return Response.prototype.clone.call(this)
  }

  const previousBody = this.body
  if (previousBody !== null && !previousBody.locked && !this.bodyUsed) {
    const slot = legacyBodySlot(this, previousBody)
    if (slot !== undefined) {
      const branches = replaceDetachedBody(previousBody)
      if (branches !== undefined) {
        Object.defineProperty(slot, 'stream', { value: branches.original })
        return createResponse(branches.copy, metadata, this.headers)
      }
    }
  }

  // Native clone validates the body, locks the previous stream, and replaces
  // the receiver's internal body. Previously obtained stream references must
  // no longer be able to read the original branch.
  const nativeClone = Response.prototype.clone.call(this)
  const original = this.body
  const nativeCopy = nativeClone.body
  if (previousBody !== null && original !== null && nativeCopy !== null) {
    const copy = splitDetachedBody(previousBody, original)
    if (copy !== undefined) {
      // The public copy owns a separate upstream branch. A native tee alone
      // retains both public branches while either is in use, so it cannot
      // release an abandoned sibling independently.
      void nativeCopy.cancel().catch(() => undefined)
      return createResponse(copy, metadata, nativeClone.headers)
    }
  }
  return preserveResponseMetadata(nativeClone, metadata)
}

/**
 * Parse the body as form data using the original media type. The redacted
 * `Content-Type` would not match the body when the secret appears in the
 * media type or the multipart boundary. The parse result holds only body
 * content, which is not redacted, so the original media type stays private.
 */
async function formData(this: Response): Promise<FormData> {
  const contentType = detachedMetadata.get(this)?.contentType
  if (contentType === undefined) {
    // eslint-disable-next-line @typescript-eslint/no-deprecated -- Forward the native Fetch body operation.
    return Response.prototype.formData.call(this)
  }
  // The native read enforces the used/locked checks and marks the body used.
  const bytes = await Response.prototype.arrayBuffer.call(this)
  try {
    // eslint-disable-next-line @typescript-eslint/no-deprecated -- Parse with the native Fetch form parser.
    return await new Response(bytes, { headers: { 'content-type': contentType } }).formData()
  } catch {
    // Fetch rejects unparseable form bodies with a TypeError. The native
    // message may quote the original media type, so it is replaced, and the
    // error is not attached as `cause`.
    throw new TypeError('The response body could not be parsed as form data')
  }
}

/** Preserve safe metadata that the constructor cannot represent on instance clones. */
function preserveResponseMetadata(response: Response, metadata: IDetachedMetadata): Response {
  const { status, redirected, url, statusText } = metadata
  if (response.status !== status) {
    Object.defineProperty(response, 'status', { value: status })
  }
  if (redirected) {
    Object.defineProperty(response, 'redirected', { value: true })
  }
  if (response.url !== url) {
    Object.defineProperty(response, 'url', { value: url })
  }
  if (response.statusText !== statusText) {
    Object.defineProperty(response, 'statusText', { value: statusText })
  }

  detachedMetadata.set(response, metadata)
  Object.defineProperty(response, 'clone', { value: clone })
  if (metadata.contentType !== undefined) {
    Object.defineProperty(response, 'formData', { value: formData })
  }
  return response
}

/** Reason phrases the `Response` constructor accepts (RFC 9110 `reason-phrase`). */
const CONSTRUCTIBLE_STATUS_TEXT = /^[\t \x21-\x7e\x80-\xff]*$/

/** Build a native Response from safe metadata and a public body branch. */
function createResponse(
  body: ReadableStream<Uint8Array> | null,
  metadata: IDetachedMetadata,
  headers: Headers,
): Response {
  const { status, statusText } = metadata
  // Fetch can deliver statuses outside the constructor's range. Use a backing
  // status that permits a body and has the same `ok` value as those statuses.
  // The constructor also rejects reason phrases that Fetch can deliver (for
  // example UTF-8 text), so the real phrase is defined on the instance.
  const init: ResponseInit = {
    status: status >= 200 && status <= 599 ? status : 500,
    statusText: CONSTRUCTIBLE_STATUS_TEXT.test(statusText) ? statusText : '',
    headers,
  }
  return preserveResponseMetadata(new Response(body, init), metadata)
}

/**
 * The response URL for diagnostics. Redirects are rejected, so the response
 * URL is the request URL: rebuild it from the template with every resolved
 * placeholder shown as `[REDACTED]`, so no part of a secret can leak through
 * URL serialization. The fragment is dropped, as in Fetch's response URL.
 */
function redactedResponseUrl(
  urlTemplate: string,
  secrets: string | Record<string, string>,
): string {
  const placeholders =
    typeof secrets === 'string'
      ? REDACTED
      : Object.fromEntries(Object.keys(secrets).map((name) => [name, REDACTED]))
  const text = resolvePlaceholders(urlTemplate, placeholders)
  try {
    const parsed = new URL(text)
    parsed.hash = ''
    return parsed.href
  } catch {
    // `[REDACTED]` is not a valid host. Keep the template's text instead.
    const hash = text.indexOf('#')
    return hash === -1 ? text : text.slice(0, hash)
  }
}

/**
 * Detach the response from the transport and redact injected credentials from
 * its metadata. A server can reflect a credential in any header name or value
 * or in the reason phrase. Known whole-secret encodings are matched (see
 * `createMetadataRedactor`); this is best-effort.
 *
 * - Header values and the reason phrase keep their text with each occurrence
 *   replaced by `[REDACTED]`.
 * - A header whose name contains a secret is dropped, because `[REDACTED]` is
 *   not a valid header name.
 * - `url` is the precomputed {@link redactedResponseUrl}. It is informational
 *   and is not meant to be dereferenced.
 * - When redaction changes `Content-Type`, the original is kept privately so
 *   `formData()` can still parse the unchanged body (see `IDetachedMetadata`).
 */
function sanitizeResponse(
  transportResponse: Response,
  redactor: IMetadataRedactor,
  url: string,
): Response {
  const { body, status, redirected } = transportResponse
  const headers = new Headers()
  for (const [name, value] of transportResponse.headers) {
    // Iteration joins Set-Cookie values; append them individually below.
    if (name === 'set-cookie' || redactor.matchesName(name)) {
      continue
    }
    headers.append(name, redactor.redact(value))
  }
  if (!redactor.matchesName('set-cookie')) {
    for (const cookie of transportResponse.headers.getSetCookie()) {
      headers.append('set-cookie', redactor.redact(cookie))
    }
  }
  const statusText = redactor.redact(transportResponse.statusText)
  const contentType = transportResponse.headers.get('content-type')
  const parsing = contentType !== null && contentType !== headers.get('content-type')
  return createResponse(
    body === null ? null : detachBody(transportResponse, body),
    { status, redirected, url, statusText, ...(parsing ? { contentType } : {}) },
    headers,
  )
}

/** Characters the URL parser removes wherever they appear in a URL. */
const URL_REMOVED = /[\t\n\r]/g

/**
 * `text` without the leading and trailing C0 controls and spaces (U+0000 to
 * U+0020) that the URL parser strips from both ends of a URL. A secret at the
 * start or end of the URL loses them on the wire.
 */
function stripUrlEdges(text: string): string {
  let from = 0
  let to = text.length
  while (from < to && text.charCodeAt(from) <= 0x20) from++
  while (to > from && text.charCodeAt(to - 1) <= 0x20) to--
  return text.slice(from, to)
}

/**
 * The forms a secret takes after URL parsing, when they differ from the
 * secret: the secret with every tab, CR, and LF removed; that form with every
 * `\` replaced by `/` (in an http, https, ws, wss, ftp, or file URL the
 * parser treats a backslash in the path as a path separator and sends `/`);
 * and each of those with leading and trailing C0 controls and spaces stripped.
 * The URL parser applies these before the request is sent, so a server that
 * reflects a secret placed in the URL, or a transport error that quotes the
 * URL, sees these forms. The backslash form is added for every scheme and
 * URL component: over-matching only redacts more, which fails safe. They are
 * added to the redaction set, which also adds their trimmed forms.
 *
 * Not covered: other rewrites the URL parser makes, such as resolving `.` and
 * `..` path segments (a secret that is, or contains, such a segment is
 * rewritten or dropped) and lowercasing (and IDNA-encoding) the host.
 */
function urlWireForms(secret: string): string[] {
  const removed = secret.replace(URL_REMOVED, '')
  const slashed = removed.replaceAll('\\', '/')
  return [removed, stripUrlEdges(removed), slashed, stripUrlEdges(slashed)].filter(
    (form) => form !== secret,
  )
}

/**
 * Validate the request headers before dispatch so an invalid header fails with
 * a fixed message. Fetch builds its headers the same way, so headers that pass
 * here cannot fail header construction inside `fetch`. Fetch normalizes a header value (trimming surrounding
 * whitespace) before rejecting it and quotes the normalized value in its
 * error, so that text can hold a form of the secret that differs from the
 * injected value. The native error is therefore never surfaced or attached as
 * `cause`; only the header name, which comes from the caller's template and
 * never holds a resolved placeholder, is reported.
 */
function validateRequestHeaders(resolved: Record<string, string>, urlTemplate: string): void {
  const probe = new Headers()
  for (const [name, value] of Object.entries(resolved)) {
    try {
      probe.append(name, value)
    } catch {
      throw new FetchError(
        `Fetch failed for ${urlTemplate}: request header "${name}" has an invalid name or value`,
        urlTemplate,
      )
    }
  }
}

/**
 * Execute a delegated HTTP fetch with secrets injected into the request.
 *
 * @param secrets - A single secret string (replaces `{{secret}}`) or a
 *   name-to-value map (replaces `{{secret:name}}`)
 * @param request - The fetch request template with placeholders
 * @param beforeDispatch - Lease check before handing the prepared request to fetch
 * @returns A detached response carrying the body stream, status, redirect flag,
 *   and response headers, with secrets redacted from its metadata.
 * @throws {FetchError} If the URL or a request header is malformed, the
 *   server sends a Fetch redirect, or the underlying network request fails.
 * @internal
 */
export async function delegatedFetch(
  secrets: string | Record<string, string>,
  request: FetchRequest,
  beforeDispatch?: () => void,
): Promise<Response> {
  // Keep this call's template for diagnostics if the caller reuses the request.
  const { url: urlTemplate, headers, body, method } = request
  const url = resolvePlaceholders(urlTemplate, secrets)

  // Delegation covers the initial destination. Reject redirects in the
  // transport and keep redirect response metadata out of the return value.
  const init: RequestInit = { redirect: 'error' }
  if (method !== undefined) {
    init.method = method
  }
  if (headers !== undefined) {
    const resolvedHeaders = resolvePlaceholdersInRecord(headers, secrets)
    validateRequestHeaders(resolvedHeaders, urlTemplate)
    init.headers = resolvedHeaders
  }
  if (body !== undefined) {
    init.body = resolvePlaceholders(body, secrets)
  }

  const secretValues = typeof secrets === 'string' ? [secrets] : Object.values(secrets)
  // Prepare everything that sanitizes the response before the request is
  // sent, so a failure here cannot happen after the secret has left.
  // The URL parser removes tab/CR/LF and strips C0 controls and spaces at the
  // URL's ends, so a secret in the URL can go on the wire in a normalized
  // form. Those forms are redacted too.
  const redactor = createMetadataRedactor([...secretValues, ...secretValues.flatMap(urlWireForms)])
  const responseUrl = redactedResponseUrl(urlTemplate, secrets)

  /** Keep fetch lookup and transport failures on the same redacted error path. */
  const fetchFailure = (error: unknown): FetchError => {
    const rawDetail = error instanceof Error ? error.message : String(error)
    // The underlying error's message can embed the placeholder-resolved URL
    // (with the injected secret) — e.g. `getaddrinfo ENOTFOUND <secret-host>`.
    // Redact the resolved URL and every secret value before including it, and
    // report the dispatched request's unresolved template, never the resolved `url`,
    // so no secret is echoed into the thrown message or the `url` field. The
    // original error is deliberately not attached as `cause`: its message
    // cannot be redacted in place and would reintroduce the leak.
    const detail = redactSecretMaterial(rawDetail, url, urlTemplate, redactor)
    return new FetchError(`Fetch failed for ${urlTemplate}: ${detail}`, urlTemplate)
  }

  let dispatch: typeof fetch
  try {
    dispatch = fetch
  } catch (error) {
    throw fetchFailure(error)
  }

  // A lease refusal keeps its authorization error type. Resolve dispatch first
  // because a global getter can run user code before returning the function.
  beforeDispatch?.()
  let transportResponse: Response
  try {
    transportResponse = await dispatch(url, init)
  } catch (error) {
    throw fetchFailure(error)
  }
  try {
    return sanitizeResponse(transportResponse, redactor, responseUrl)
  } catch {
    // Never echo a non-transport error: its text can be derived from response
    // metadata that still holds the secret. Release the connection.
    void transportResponse.body?.cancel().catch(() => undefined)
    throw new FetchError(
      `Fetch failed for ${urlTemplate}: the response metadata could not be processed`,
      urlTemplate,
    )
  }
}
