---
'vaultkeeper': patch
'@vaultkeeper/wasm': minor
---

Prevent deleting a current file-backed credential from exposing its retired legacy value.
Preserve replacements stored while deleting linked or legacy-only credentials, and apply the same
legacy deletion semantics to the WASM SDK and native Rust backend.
