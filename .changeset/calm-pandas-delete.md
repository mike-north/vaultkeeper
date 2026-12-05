---
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
---

Prevent deleting a current file-backed credential from exposing its retired legacy value.
Preserve replacements stored while deleting linked or legacy-only credentials, and apply the same
legacy deletion semantics to the WASM SDK and native Rust backend.

**Behaviour change:** the fallback to the pre-0.x `$HOME/.vaultkeeper/file` store now applies only
when vaultkeeper uses the machine-default config directory (matched by identity, so a trailing
slash or a symlink to it still counts). With a custom config directory (`VAULTKEEPER_CONFIG_DIR`
or `configDir`), secrets that exist only at the old location are no longer read, listed or
deleted. Move them into `<configDir>/file`, or set the file backend's `path` to the old directory.

If the old location cannot be probed or unlinked (for example `EACCES`), `delete` now still removes
the current entry and records a suppression marker so the retired copy cannot resurface, then
reports the legacy error. While that fallback is active, `list` reports a failure to read the
current file store (other than the directory not existing) instead of returning legacy IDs whose
suppression markers it could not read.

File-backed `store` now reserves its staging file exclusively, so concurrent writes cannot publish
one another's ciphertext, and removes the staging file when a write fails.

**Host changes:** `fileExists` in the Node host (`createNodeHost`) and the native CLI host no
longer follows symlinks: a dangling symlink now reports present, so deletion can remove it. The
native CLI's fallback when `HOME` is unset now uses the account's home directory from the password
database instead of `/tmp`.
