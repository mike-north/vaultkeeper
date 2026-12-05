---
'@vaultkeeper/wasm': patch
---

Native CLI (`vaultkeeper-core` hosts that implement file locking): writers waiting for the revocation-state lock now back off with jitter and give up after 10 seconds of waiting, not after a fixed number of attempts. Many concurrent `session revoke` or key-rotation calls on a slow or busy machine no longer fail with a lock timeout while the holder is still making progress. The timeout message now says the lock may be abandoned and can be deleted if no other vaultkeeper process is running. The WASM SDK does not lock and is unaffected.
