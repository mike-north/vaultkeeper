---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Initialize owner-only persistent keys under Node's permission model, including with a restrictive umask and long vault paths that fit the publication lock. Keep application preloads out of the filesystem helper when a lock path requires relative I/O.
