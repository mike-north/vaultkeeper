---
'@vaultkeeper/wasm': patch
---

Native `run --token` admission of a finite-use token now re-checks the persisted encryption keys after it commits the use, and refuses the token (`KeyRevoked`) if its key was revoked or rotated out meanwhile. This orders native admissions against key changes made through the TypeScript library or the WASM SDK, which cannot take the native CLI's OS-level `.token-admission.lock`. In that race the use stays spent: admission fails closed.
