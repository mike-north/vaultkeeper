/** Secret redaction for buffered text output. */

/**
 * Characters added to ECMAScript whitespace for the wider strip class. The
 * class is a deliberate superset of what common runtimes strip: Python's
 * `str.strip()` also strips the C0 information separators U+001C–U+001F and
 * NEXT LINE U+0085, Rust's `trim()` and Go's `strings.TrimSpace` strip U+0085
 * (but neither strips U+001C–U+001F), and NUL is included defensively,
 * although none of these strips it (NUL padding is common in C-style output).
 */
const EXTRA_STRIPPED = new Set([0x00, 0x1c, 0x1d, 0x1e, 0x1f, 0x85])

/** ECMAScript whitespace and line terminators (what `trim()` strips). */
const ECMASCRIPT_WHITESPACE = /^\s$/u

/** Whether `char` is in the wider strip class used by {@link secretVariants}. */
function isWideWhitespace(char: string): boolean {
  return EXTRA_STRIPPED.has(char.charCodeAt(0)) || ECMASCRIPT_WHITESPACE.test(char)
}

/** `text` with leading and/or trailing wide whitespace removed. */
function wideTrim(text: string, start: boolean, end: boolean): string {
  let from = 0
  let to = text.length
  // Every wide-whitespace character is a single UTF-16 code unit.
  while (start && from < to && isWideWhitespace(text.charAt(from))) from++
  while (end && to > from && isWideWhitespace(text.charAt(to - 1))) to--
  return text.slice(from, to)
}

/**
 * The secret and its whitespace-stripped forms, without duplicates or empty
 * strings: the `trim()`, `trimStart()`, and `trimEnd()` forms, and the same
 * three forms stripped with a wider class (ECMAScript whitespace plus NUL,
 * U+001C–U+001F, and U+0085), because Python, Rust, and Go strip some
 * characters that ECMAScript's `trim()` keeps. The class is a deliberate
 * superset: Python strips U+001C–U+001F and U+0085, Rust and Go strip only
 * U+0085 of these, and none strips NUL.
 *
 * Consumers routinely strip surrounding whitespace before echoing a value:
 * a child process may print the trimmed secret, and Fetch trims a header
 * value before its constructor rejects it, so the error text holds the trimmed
 * form rather than the exact secret. Redacting only the exact value would
 * leave those forms visible.
 *
 * A secret whose stripped core is very short (for example a single character
 * surrounded by whitespace) makes that core a pattern of its own, so every
 * occurrence of it is redacted: this over-redacts broadly but fails safe.
 *
 * @internal
 */
export function secretVariants(secret: string): string[] {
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
  ].filter((variant) => variant.length > 0)
}

/**
 * The token substituted for a redacted secret value.
 *
 * @public
 */
export const REDACTED = '[REDACTED]'

/**
 * Replace every occurrence of each secret value in `text` with `replacement`.
 *
 * This is used to scrub captured child-process `stdout`/`stderr` so a secret
 * injected into a delegated command never surfaces in the returned output.
 *
 * Before redacting, the secret set is normalized so masking is complete and
 * order-independent:
 *
 * - **Whitespace-stripped forms are added.** For each secret, its `trim()`,
 *   `trimStart()`, and `trimEnd()` forms are redacted too, and the same forms
 *   stripped with a wider class (adding NUL, U+001C–U+001F, and U+0085, a
 *   deliberate superset: Python's `str.strip()` strips U+001C–U+001F and
 *   U+0085, Rust's `trim()` and Go's `strings.TrimSpace` strip U+0085, and NUL
 *   is added defensively), because a program
 *   that echoes a secret often strips its surrounding whitespace or newlines.
 *   A secret whose stripped core is very short makes that core a pattern of
 *   its own, which over-redacts broadly but fails safe.
 * - **Empty/whitespace-only values are dropped.** An empty string matches
 *   between every character, and a whitespace-only value matches ubiquitous
 *   whitespace, so redacting either would blank the text rather than a secret.
 * - **Duplicates are removed** so each distinct value is processed once.
 *
 * Redaction is a single pass over `text`: every occurrence of every value is
 * located in the original text, overlapping occurrences are merged into one
 * range, and each range is replaced once. Replacement text is never searched
 * again, so a secret that matches part of `replacement` cannot garble an
 * earlier replacement, and a value that is a substring or prefix of another
 * (redacting `"abc"` inside `"abc123"`) never leaves part of the longer value
 * visible.
 *
 * Both arguments are treated fully literally: the secret is matched as a
 * plain substring (never as a regular expression), and `replacement` is
 * inserted verbatim (no `$&`-style substitution patterns).
 *
 * @param text - The text to scrub.
 * @param secrets - The secret values to redact. Every non-empty, non-whitespace
 *   value, and each of its whitespace-stripped forms, has all of its
 *   occurrences replaced.
 * @param replacement - The token to substitute for each occurrence, inserted
 *   literally. Defaults to {@link REDACTED}.
 * @returns `text` with every occurrence of each redactable secret replaced.
 *
 * @public
 */
export function redactSecrets(
  text: string,
  secrets: readonly string[],
  replacement: string = REDACTED,
): string {
  const patterns = [...new Set(secrets.flatMap(secretVariants))].filter(
    (secret) => secret.trim().length > 0,
  )
  const ranges: [number, number][] = []
  for (const pattern of patterns) {
    // Overlapping occurrences are collected too; merging covers them whole.
    for (let at = text.indexOf(pattern); at !== -1; at = text.indexOf(pattern, at + 1)) {
      ranges.push([at, at + pattern.length])
    }
  }
  if (ranges.length === 0) {
    return text
  }
  let out = ''
  let cursor = 0
  for (const [start, end] of mergeRanges(ranges)) {
    out += text.slice(cursor, start) + replacement
    cursor = end
  }
  return out + text.slice(cursor)
}

/**
 * Sort `[start, end)` ranges and merge overlapping ones, so overlapping
 * matches of different secrets become a single redaction. Adjacent ranges
 * stay separate.
 *
 * @internal
 */
export function mergeRanges(ranges: [number, number][]): [number, number][] {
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
