---
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
'@vaultkeeper/cli': minor
---

File store keys are now wrapped under a passphrase (Argon2id, AES-256-GCM) instead of resting as a
plain key file. Set `VAULTKEEPER_PASSPHRASE` to create and open stores; the TypeScript library, the
native CLI and the WASM SDK read the same wrapped format. A plain key file is accepted only with
`VAULTKEEPER_DEV_PLAIN_KEY=1` (development), and `doctor` warns when it is set. Existing plain key
files need that flag until they are re-created under a passphrase. A missing or wrong passphrase
raises `BackendLockedError`.
