---
'@vaultkeeper/wasm': minor
'vaultkeeper': patch
---

Honor the configured file backend storage path for secret operations.
Propagate inaccessible configuration errors instead of silently using the default store.
Keep signing entries separate when a configured directory resolves to the vault's signing store.
Keep existing credentials accessible when the signing directory moves or becomes inaccessible,
while preserving authenticated signing envelopes left in configured or implicit file stores.
Read, list, update, and delete the secret-only filenames emitted by the Rust file backend so
configured stores remain interoperable between the WASM and TypeScript packages without exposing
or deleting same-name native signing identities.
File-store entries and the file store's own key files that are symbolic links are now refused
instead of followed (the config directory's `.keys.wrap` is still followed, as before), and entries
are written by renaming a new file into place, so a link planted in a configured directory
cannot redirect a secret write onto signing state elsewhere.
Native CLI and WASM users who had `backends[].path` set were previously storing secrets in the
default `<configDir>/file` directory, which is no longer read for them. To keep them while the
configured directory has no `.key` of its own, copy `.key` from `<configDir>/file` into it, then
move each `<hex-id>.enc` there under the secret-only name `<hex-id>.sec`, never replacing an
existing file (for example with `mv -n`): a configured directory can hold native signing identities
under the `.enc` name. Alternatively, remove `path` to keep using the default store.
Listing now keeps a leading U+FEFF in secret IDs, and when the signing wrapping key cannot be read,
secrets that authenticate under the store's own key remain usable.
Custom WASM hosts that do not implement `canonicalizePath` now fail with `ENOTSUP` for an explicit
`backends[].path`, and once `.keys.wrap` exists they write new entries in the implicit default store
with the `.sec` suffix, which older releases cannot read.
