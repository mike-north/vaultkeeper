---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Use the local trust manifest directly for executable verification. The TypeScript SDK no longer loads Sigstore during classification. Tier 1 remains reserved.
