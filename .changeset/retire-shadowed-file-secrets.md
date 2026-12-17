---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': patch
---

Deleting a secret stored alongside signing identities now clears its older encrypted copy before removing the replacement. Restoring a previous file-store key can no longer recover that deleted secret. Envelopes that authenticate as signing identities are preserved.

Deletion now leaves both entries intact when the signing wrapping key cannot be read or unlocked, and explains how to retry.

Missing or invalid signing wrapping material also blocks deletion of an ambiguous older envelope, while entries proven to be secrets or invalid envelopes can still be removed.
