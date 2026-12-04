---
'vaultkeeper': minor
'@vaultkeeper/wasm': patch
---

Preserve the prior macOS Keychain credential when a replacement is rejected. Replace credentials only in their owning keychain and confirm absence across the search list before creating an item. Credentials are sent over stdin, never in command-line arguments.

**Behaviour changes:**
- Creating a new Keychain item now goes through one `security -i` command line, so a new value is limited to about 3 KB (4094 bytes after base64 encoding and the command itself). Larger new values fail with an `ExecError` before anything is written. Replacing an existing item has no such limit. The TypeScript backend previously accepted larger new values; the Rust backend previously split them silently.
- New items require an ID without line breaks or NUL. In the TypeScript backend, existing IDs with line breaks, or longer than the input limit, can still be rotated. The Rust backend (`@vaultkeeper/wasm` and the native CLI) rejects such IDs for every store, including replacements.
- Creating a secret now fails, instead of succeeding, when any keychain in the search list cannot be read.
