---
'vaultkeeper': patch
---

Report unusable persisted token-key state with recovery steps instead of treating it as absent. A missing or truncated `.keys.wrap` beside an existing `keys.enc`, a `keys.enc` that is not a regular file (such as a directory or FIFO, which no longer blocks startup), and an authenticated snapshot whose previous key is invalid now fail `VaultKeeper.init` with a `DecryptionError` that says how to recover, and leave both files unchanged. Key rotation persists the grace-period expiry as whole milliseconds, rounded up, so the native CLI can read it after a fractional `gracePeriodDays`.
