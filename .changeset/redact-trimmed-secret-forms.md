---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
---

Redact whitespace-trimmed forms of secrets. `delegatedFetch`/`VaultKeeper.fetch()` and `delegatedExec`/`VaultKeeper.exec()` (and `redactSecrets`) now also mask each secret's `trim()`, `trimStart()`, and `trimEnd()` forms, longest first, so a secret with leading or trailing whitespace or newlines no longer leaks through a `FetchError` message, response metadata, or exec output in its trimmed form. A request header that Fetch rejects is now reported by name with a fixed message instead of the native error, which quoted the normalized header value. `vaultkeeper exec` in `@vaultkeeper/cli` masks the same trimmed forms in streamed output.
