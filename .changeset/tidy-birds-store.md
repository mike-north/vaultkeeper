---
'@vaultkeeper/cli': minor
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
---

**Behaviour change:** `vaultkeeper store` (both the npm CLI and the native CLI) now stores stdin exactly as given, except that one final line ending (`\n` or `\r\n`) is removed. Use the new `--raw` flag to keep that final line ending too. Input that is empty or whitespace-only is rejected without overwriting an existing value, and the npm CLI rejects stdin that is not valid UTF-8.

Earlier versions trimmed all trailing whitespace (leading whitespace was already kept). The same input can therefore now store a different value. Check scripts that re-provision secrets after upgrading, in particular when:

- the input has trailing spaces or tabs;
- a file ends in a blank line (`store < token.txt` with `tok\n\n` now stores `tok\n`);
- on Windows `cmd.exe`, `echo tok | vaultkeeper store` keeps the space before the pipe (`tok `). Use `echo tok| vaultkeeper store` instead.

**Secret Service (Linux):** retrieving a credential no longer drops a final newline from the stored value. Items whose stored value ends in `\n` (for example written through the library with `vault.store(id, "x\n")`, or by hand with `echo x | secret-tool store …`) are now returned with that newline. Items stored through either CLI before this release were trimmed when stored and are unaffected.
