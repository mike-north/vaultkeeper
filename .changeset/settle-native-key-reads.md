---
'@vaultkeeper/wasm': patch
---

The native CLI host now settles a pending `.vkl`-guarded rename before returning key material (`.key`, `.k.r`, `.keys.wrap`, `.keys.wrap.r`, `keys.enc`), matching the WASM Node host and the TypeScript library. A native write that opened a key a linker published while another writer's rename fallback held `.vkl` could otherwise seal a record under a key that the rename then replaced, leaving the record undecryptable (#469). A lock that stays held past the wait budget fails with the typed lock error instead of returning the provisional key.
