---
'@vaultkeeper/wasm': minor
'vaultkeeper': minor
'@vaultkeeper/cli': patch
---

Require the Rust keeper to acknowledge audit decisions for TypeScript secret writes, deletions, existence checks, and backend capability probes. The TypeScript SDK uses the new WASM host custody API with the application's existing backend. Restore a writable, owner-only Node audit log if a request is refused because its decision could not be recorded.
