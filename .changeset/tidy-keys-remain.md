---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Preserve owner access under restrictive umasks and fail closed on dangling persistent-state symlinks. Clarify the WASM host publisher's borrowed buffer lifetime.

Directories that the TypeScript library and the WASM SDK's Node host create for a vault (the config directory, `file/`, and `file/signing-keys/`) get owner access back after a restrictive umask such as `0o400` removes it. Before, the first store into a new `file/` directory failed with `EACCES` because the sealed-record check could not list it. Directories that already exist keep their permissions, so an existing directory that cannot be listed still blocks key creation. On macOS, the native CLI and the WASM SDK's Node host now stage new file-store master keys and wrapping keys in an ACL-free private directory, as they already did for replaced files, so a key published into a directory that grants inherited read ACLs does not inherit them. When a re-read of a missing key fails with a filesystem or lock error after sealed records are found, the native CLI and the WASM SDK now report that error, not a missing-key refusal that advises deleting records. The native CLI and WASM SDK now list a file-store secret-only (`.sec`) entry that exists but cannot be read, as the TypeScript library does, instead of silently omitting it; only a dangling link or a vanished entry is omitted.
