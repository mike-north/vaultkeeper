---
'@vaultkeeper/wasm': patch
---

Enforce finite-use token budgets across restarted and concurrent native CLI invocations. Order usage commits against native key rotation and revocation, and refuse queued launches without spending a use if their token's key was revoked while waiting.

Clear transient plaintext key-state buffers after loading persisted keys.

Finite-use tokens are now refused by the native CLI when the config directory is not owned by the current user or is writable by group or others (for example `0775` under umask `002`). Run `chmod 700` on the config directory to fix this. Tokens without a use limit are unaffected. The budget is enforced by the native CLI only; the TypeScript CLI and the WASM SDK still count uses per process.
