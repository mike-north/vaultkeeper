---
'vaultkeeper': minor
'@vaultkeeper/cli': minor
'@vaultkeeper/wasm': minor
---

Upgrade older file store entries with `vaultkeeper migrate`, or preview the authenticated counts with `vaultkeeper migrate --dry-run`. The TypeScript `migrateFileStore` and Rust `FileBackend::migrate` APIs use the same forward-only format implementation. Migration retains encrypted originals until replacements have been read back and verified, then marks the store to refuse older entries.
