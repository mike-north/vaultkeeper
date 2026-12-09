---
'@vaultkeeper/wasm': patch
---

The Rust file backend (native CLI and WASM SDK) now writes to a store directory near the platform path limit. When its usual stage name beside an entry is too long, it falls back to a short random hex stage name as long as the entry's own name (at least 24 bits for the shortest entry, up to 128), so it fits wherever the entry does, as the TypeScript library already does. The native CLI now reports `ENAMETOOLONG` when it cannot create or link a publication stage, so this fallback can happen; failures after a file is published carry no such code. On hosts without no-replace file creation, a writer now re-reads its stage before publishing it and picks a fresh name if another writer overwrote it, so an entry never receives another entry's ciphertext through a shared stage name.

Known limitation: a crash between writing a compact stage and renaming it leaves an undotted stage file (encrypted, owner-only) in the store directory, which nothing removes yet. It is not listed or read as an entry.
