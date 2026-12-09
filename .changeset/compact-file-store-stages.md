---
'@vaultkeeper/wasm': patch
---

The Rust file backend (native CLI and WASM SDK) now writes to a store directory near the platform path limit. When its usual stage name beside an entry is too long, it falls back to a short stage name that fits wherever the entry does, as the TypeScript library already does. The native CLI now reports `ENAMETOOLONG` from file publication so this fallback can happen.
