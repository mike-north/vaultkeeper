---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Recover interrupted file publication when Linux or macOS reuses a publisher's PID, or when an identified Linux machine reboots with the store on a supported local filesystem. Preserve first-time file storage at the macOS path limit and keep built-in WASM rename fallback writes within the bridge's key-byte lifetime.
