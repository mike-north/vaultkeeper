---
'@vaultkeeper/wasm': patch
'vaultkeeper': patch
---

`doctor` now confirms the macOS `security` command exists by checking for `/usr/bin/security` instead of running it, so a preflight check can no longer reach the login keychain or raise a keychain password prompt.
