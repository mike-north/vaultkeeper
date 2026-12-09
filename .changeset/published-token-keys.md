---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': minor
---

Open vaults now pick up token-key changes from other processes. Authorization refuses tokens sealed with revoked keys, and minting uses the replacement key. Rotation still honors its configured grace period. Token operations fail if the vault cannot verify the persisted keys.

WASM callers must use `await vault.authorize(jwe)`. Custom WASM hosts must implement `fileFingerprint`, returning `{ dev, ino, size, mtimeNs }` as bigints or `undefined` when the file is absent. `createNodeHost()` supplies it. Rust callers must pass their host and await `VaultKeeper::authorize`, use a mutable vault for `setup`, and provide `HostPlatform::file_fingerprint` when using persisted token keys.
