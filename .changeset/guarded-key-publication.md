---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Preserve single-winner initialization of persistent keys and token state on filesystems without hard links. Continue to publish signing identities atomically and report missing or malformed key material when opening existing sealed state.
