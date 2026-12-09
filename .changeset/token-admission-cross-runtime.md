---
'@vaultkeeper/wasm': patch
---

Native `run --token` admission of a finite-use token now re-checks the persisted encryption keys after it commits the use, and refuses the token (`KeyRevoked`) if its key was revoked or rotated out meanwhile. This orders native admissions against key changes made through the TypeScript library or the WASM SDK, which cannot take the native CLI's OS-level `.token-admission.lock`. In that race the use stays spent: admission fails closed. A transient filesystem error on that re-check is retried once before failing closed.

Native `run --token` with an unlimited-use token now also checks its encryption key against a fresh read of the persisted key state (no lock or usage ledger), so a key revoked (or rotated out of grace) after the CLI started is refused with `KeyRevoked` instead of being honoured from the startup snapshot.
