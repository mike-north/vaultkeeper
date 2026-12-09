---
'@vaultkeeper/wasm': patch
---

The native CLI host now settles a pending `.vkl`-guarded rename before returning key material (`.key`, `.k.r`, `.keys.wrap`, `.keys.wrap.r`, `keys.enc`), matching the WASM Node host and the TypeScript library. A native write that opened a key a linker published while another writer's rename fallback held `.vkl` could otherwise seal a record under a key that the rename then replaced, leaving the record undecryptable (#469). A lock that stays held past the wait budget fails with the typed lock error instead of returning the provisional key. A failure to take the lock while settling a key read names the `.vkl` lock rather than the key file.

Operational note: because key reads now wait on `.vkl`, a `.vkl` lock that is never released and cannot be reclaimed automatically (for example one left by a process on another host sharing the directory) now makes key reads — `retrieve`, signing and token-state loads — wait for the 10-second budget and then fail, not only writes. Recovery is unchanged: once no vaultkeeper process is writing to that directory, delete its `.vkl` lock directory.
