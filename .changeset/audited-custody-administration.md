---
'@vaultkeeper/wasm': minor
---

The native CLI and WASM SDK require keeper audit acknowledgement before storing or deleting a secret or creating or rotating a vault key. The native CLI also records backend capability probes. Emergency key and lease revocations remain available when recording fails. Rust embedders can use `VaultKeeper::init_governed` to enable keeper audit admission for key management.
