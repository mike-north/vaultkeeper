---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
'@vaultkeeper/cli': patch
---

A process now derives a passphrase-wrapped store key once and reuses it while the key file and passphrase are unchanged, so listing a large file store no longer repeats the Argon2id derivation for every entry.
