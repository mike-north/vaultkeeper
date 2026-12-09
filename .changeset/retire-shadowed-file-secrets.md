---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': patch
---

Deleting a secret stored alongside signing identities now clears its older encrypted copy before removing the replacement. Restoring a previous file-store key can no longer recover that deleted secret. Envelopes that authenticate as signing identities are preserved.
