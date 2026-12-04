---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Preserve the prior macOS Keychain credential when a replacement is rejected. Replace credentials only in their owning keychain and confirm absence across the search list before creating an item. Credentials are sent over stdin, never in command-line arguments. New items require an ID without line breaks or NUL. A new value too large for one `security` command line is created as an empty placeholder and then filled, so values of any size can still be stored. Existing IDs with line breaks or longer than the input limit can still be rotated.

Creating a secret now fails, instead of silently succeeding, when a keychain in the search list cannot be read. A search-list entry whose keychain file no longer exists is skipped.
