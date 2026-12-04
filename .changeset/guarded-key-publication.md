---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Preserve single-winner initialization of persistent keys and token state on filesystems without hard links. Continue to publish signing identities atomically and report missing or malformed key material when opening existing sealed state.

The TypeScript library, native CLI and WASM SDK no longer replace a malformed file-store master key (`file/.key`) or wrapping key (`.keys.wrap`), and no longer create a fresh one in place of a missing key, while sealed records depend on it (`file/*.enc`, `file/signing-keys/*.enc`, `keys.enc` or `signing/*.enc`). Storing a secret, enrolling a signing key, or writing first token state then fails with a `DecryptionError` naming the key file, instead of making those records permanently undecryptable. Restore the original key file from a backup. A record directory that cannot be listed counts as holding records, so it also blocks repair; the WASM host's `listDir` now reports only a missing directory as empty and surfaces other failures as filesystem errors. A malformed or missing key with nothing sealed under it is still repaired or created.
