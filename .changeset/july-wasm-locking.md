---
'@vaultkeeper/wasm': minor
---

Add `LockingNotSupportedError`, reserved for hosts that report they cannot create an exclusive lock file. The Node.js host does not yet provide one, so no current SDK path throws it (#353).

This release also carries Rust core and native CLI changes, which share this version:

- The native CLI locks the revocation state's read-modify-write, so concurrent revocations no longer lose updates (#353).
- Session signing leases are redeemed through the core handle table (#330).
- The public `HandleTable::insert_signing` path can no longer bypass the signing-handle gate (#347).
- The native CLI gains the `run` verb with full stdio and signal pass-through (#335). `exec` is folded into `run --token` / `--as` and is deprecated (#350).
