---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': patch
---

Refuse hard-linked file-store records and key files with recovery instructions. Readers wait for an active writer to finish removing its staging link before using a newly published file.
