---
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
---

Prevent deleting a current file-backed credential from exposing its retired legacy value.
Preserve replacements stored while deleting legacy-only credentials, and apply the same legacy
deletion semantics (for both `.enc` and `.sec` entries) to the WASM SDK and native Rust backend.
The `<hex id>.del` suppression marker holds no ciphertext and never blocks creating the store's key.

**Behaviour change:** the fallback to the pre-0.x `$HOME/.vaultkeeper/file` store now applies only
when vaultkeeper uses the machine-default config directory (matched by identity, so a trailing
slash or a symlink to it, or to a parent of a not-yet-created default, still counts; an empty
`HOME` disables the fallback). With a custom config directory (`VAULTKEEPER_CONFIG_DIR`
or `configDir`), secrets that exist only at the old location are no longer read, listed or
deleted. Move them into `<configDir>/file`, or set the file backend's `path` to the old directory.

If the old location cannot be probed or unlinked (for example `EACCES`), `delete` now still removes
the current entry and records a suppression marker so the retired copy cannot resurface, then
reports the legacy error. Released TypeScript versions before this one ignore `.del` markers, so
when `delete` reports that the old-location copy could not be unlinked, remove it by hand. A
current entry that is a link is still refused (`ELOOP`) and left untouched, but the old-location
copy is suppressed and removed first; remove the link, then run delete again. While that fallback is active, `list` reports a failure to read the
current file store (other than the directory not existing) instead of returning legacy IDs whose
suppression markers it could not read.

The native Rust file backend (used by the WASM SDK) now reserves its staging file exclusively, so
concurrent writes cannot publish one another's ciphertext, and removes the staging file when a
write fails.

**Host changes:** the native CLI's fallback when `HOME` is unset now uses the account's home
directory from the password database instead of `/tmp`.

**WASM host:** `createNodeHost()` defines `legacyFileStoreDir` as a non-enumerable property, so a
spread host with an overridden `configDir()` no longer inherits the legacy store.
