---
'vaultkeeper': patch
---

Keep substituted credentials out of delegated fetch response metadata. The response and its clones keep the body stream, numeric status, redirect flag, response headers, and reason phrase. Redaction of injected secrets from header values and `statusText` is best-effort. These whole-secret forms are replaced with `[REDACTED]`: the raw value, its Latin-1 decoding, URL/percent encodings (in either hex case), base64 and base64url (including Basic credentials), hex, JSON string escapes, and the value with surrounding HTTP whitespace trimmed. The encoded forms are also matched after percent-decoding, so a URL-encoded base64, hex, or JSON form is covered. A base64 token whose decoded bytes contain the secret (for example Basic credentials around a short secret), and an IDNA (punycode) hostname label whose Unicode form contains it, are replaced whole. A server that transforms or truncates the secret, changes its letter case, or splits it across headers, is not covered. A header whose name contains a secret is dropped. When redaction changes `Content-Type` (for example a secret inside the media type or a multipart boundary), `formData()` on the response and its clones still parses the body with the original media type, which stays private: `headers` and `blob().type` show only the redacted value. `url` is the request URL template with each placeholder shown as `[REDACTED]`. The body is not redacted: the server can echo the secret there.

`response.type` changes from `basic` to `default`, because the response is rebuilt from its parts. A UTF-8 reason phrase that the `Response` constructor rejects is still exposed as `statusText`.

Calling `response.clone()` locks the previous body stream and gives the original and clone separate readable branches.

Delayed body reads remain available, and responses retain statuses that native Fetch accepts outside the `Response` constructor's range (above 599). A clone made by calling `Response.prototype.clone` directly on the response, instead of `response.clone()`, reports such statuses as 500, has an empty `url`, and may report an empty `statusText`.

A retained body stream stays readable after its response is collected, even after `response.clone()`. A pending body read can finish when the caller keeps only its promise. Abandoning all readers and clones of an unread response allows Node to release its connection.
