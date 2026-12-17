---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': patch
---

Protect macOS key publication from inherited read permissions. When ACL removal fails, Vaultkeeper explains how to restore private writes. Both CLIs and Node SDKs offer an explicit opt-in that continues with a warning when ACL removal is unavailable.
