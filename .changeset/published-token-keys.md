---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': minor
---

Open vaults now pick up token-key changes from other processes. Authorization refuses tokens sealed with revoked keys, and minting uses the replacement key. Rotation still honors its configured grace period. Token operations fail if the vault cannot verify the persisted keys.

On macOS, rotation and revocation publish replacement key state from a private staging directory with inherited ACLs cleared.

WASM callers must use `await vault.authorize(jwe)`. Custom WASM hosts must implement `fileFingerprint`, returning `{ dev, ino, size, mtimeNs }` as bigints or `undefined` when the file is absent. `createNodeHost()` supplies it. The raw WASM bindings `resolveSecretClaims` and `releaseHandle` can return an authorization error while a token operation holds the vault. Await the pending operation before retrying.

Rust callers pass their host and await `VaultKeeper::authorize`, use a mutable vault for `setup`, and provide `HostPlatform::file_fingerprint` with a `FileFingerprintStatus` result for persisted token keys. `resolve_profile` takes mutable `ResolveOptions` with the vault and host so every profile lease checks for key changes before issuance. On a persisted vault, the next token operation reloads disk state and discards unpublished edits made through `key_manager_mut()`.
