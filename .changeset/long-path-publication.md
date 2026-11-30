---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Initialize persistent keys in long vault paths without child-process permission when the lock paths fit the filesystem limit. Keep application preloads out of the filesystem helper when a lock path requires relative I/O.
