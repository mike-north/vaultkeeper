---
'vaultkeeper': patch
'@vaultkeeper/wasm': minor
---

Keep the first published wrapping key, file-store master key, and token state when multiple vaults initialize concurrently. Diagnose missing key material on read without generating a replacement.

Preserve owner access under restrictive umasks in the native and WASM hosts, and accept cross-realm byte arrays in the WASM host bridge.

**Breaking for custom hosts:** a custom Rust `HostPlatform` or WASM host object that implements neither `write_file_if_absent` / `writeFileIfAbsent` nor `publish_file_if_absent` / `publishFileIfAbsent` now fails on first use with `LockingNotSupported` (`LockingNotSupportedError` in the WASM SDK), because the first key can no longer be published without a create-if-absent primitive. The built-in native CLI host and `createNodeHost()` implement both and are unaffected. A WASM host whose `fileExists` resolves to anything other than a boolean is now an error rather than being treated as "absent".

**Behaviour change:** a `keys.enc` that exists but cannot be authenticated or parsed with `.keys.wrap` now fails closed with a `DecryptionError` instead of being silently regenerated, which would have discarded its revocation state. The error names the file and how to recover: restore `keys.enc` and `.keys.wrap` from a backup, or delete `keys.enc` to start a fresh key state (every token issued so far then stops working).
