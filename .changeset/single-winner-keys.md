---
'vaultkeeper': patch
'@vaultkeeper/wasm': minor
---

Keep the first published wrapping key, file-store master key, and token state when multiple vaults initialize concurrently. Diagnose missing key material on read without generating a replacement.

Preserve owner access under restrictive umasks in the native and WASM hosts, and accept cross-realm byte arrays in the WASM host bridge.

**Breaking for custom hosts:** a custom Rust `HostPlatform` or WASM host object that implements neither `write_file_if_absent` / `writeFileIfAbsent` nor `publish_file_if_absent` / `publishFileIfAbsent` now fails on first use with `LockingNotSupported` (`LockingNotSupportedError` in the WASM SDK), because the first key can no longer be published without a create-if-absent primitive. The built-in native CLI host and `createNodeHost()` implement both and are unaffected. A WASM host whose `fileExists` resolves to anything other than a boolean is now an error rather than being treated as "absent".

**Behaviour change:** a `keys.enc` that exists but cannot be authenticated or parsed with `.keys.wrap` now fails closed with a `DecryptionError` instead of being silently regenerated, which would have discarded its revocation state. The error names the file and how to recover: restore `keys.enc` and `.keys.wrap` from a backup, or delete `keys.enc` to start a fresh key state (every token issued so far then stops working).

On filesystems without hard links, publication falls back to a rename guarded by a `.vkl` lock directory in the vault. A writer that publishes by hard link confirms afterwards that the destination is still its own file (same inode), so it never reports success alongside a rename-fallback writer from another process or runtime, even one that has already released the lock; a writer that finds the file already present waits for any such pending rename before adopting it. If such a writer finds `.vkl` held and the lock stays held past the 10-second wait (for example, an abandoned lock from a crashed process on another boot), it fails with a lock error naming `.vkl` even though its own file may already be in place. To recover, make sure no vaultkeeper process is using the directory, delete the `.vkl` directory, and retry; the retry uses whichever file is in place.
