---
'vaultkeeper': patch
---

Keep substituted credentials out of delegated fetch response metadata. The response and its clones keep the body stream, numeric status, redirect flag, response headers, and reason phrase. Every occurrence of an injected secret in a header value, `statusText`, or `url` is replaced with `[REDACTED]`, matching the raw value and its Latin-1, URL-encoded, and base64 forms. A header whose name contains a secret is dropped. The body is not redacted.

Calling `response.clone()` locks the previous body stream and gives the original and clone separate readable branches.

Delayed body reads remain available, and responses retain statuses that native Fetch accepts outside the `Response` constructor's range. A clone made by calling `Response.prototype.clone` directly on the response reports such statuses as 500 and has an empty `url`.

A retained body stream stays readable after its response is collected, even after `response.clone()`. A pending body read can finish when the caller keeps only its promise. Abandoning all readers and clones of an unread response allows Node to release its connection.
