---
'@vaultkeeper/wasm': minor
'vaultkeeper': patch
'@vaultkeeper/cli': patch
---

Require keeper audit acknowledgement for TypeScript setup reads and sealed
secret delivery through the SDK and CLI. Keep accessors synchronous and retain
the existing sealed-token admission and dispatch expiry checks.
