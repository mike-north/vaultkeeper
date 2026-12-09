---
'@vaultkeeper/wasm': patch
---

The Rust file backend (native CLI and WASM SDK) now writes to a store directory near the platform path limit. When its usual stage name beside an entry is too long, it falls back to a short random hex stage name as long as the entry's own name (at least 24 bits for the shortest entry, up to 128), so it fits wherever the entry does, as the TypeScript library already does. The fallback is used only where the host creates the stage without replacing an existing file (the native CLI and the Node.js host on filesystems with hard links). On a host with only best-effort reservation (a custom WASM host without `writeFileIfAbsent`, or the native CLI on a filesystem without hard links) the store still fails with `ENAMETOOLONG` there, because two writers could pick the same short name. The native CLI and the Node.js WASM host now report `ENAMETOOLONG` only when they cannot create or link a publication stage, so this fallback can happen; failures after a file is published carry no errno code.

On hosts with only best-effort reservation, a writer now also re-reads its (ordinary, 64-bit) stage before publishing it and picks a fresh name if another writer overwrote or already published it. This narrows the window in which an entry could receive another entry's ciphertext through a shared stage name; it does not close it.

Known limitation: a crash between writing a compact stage and renaming it leaves an undotted stage file (encrypted, owner-only) in the store directory, which nothing removes yet. It is not listed or read as an entry.
