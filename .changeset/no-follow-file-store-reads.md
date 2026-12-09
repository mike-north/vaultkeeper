---
'@vaultkeeper/wasm': minor
---

Read file-store entries and their `.key` without following links or blocking on special files in the native CLI and the WASM SDK (#467, #471). The file backend checked each entry and `.key` for links and then read it by path. A writer of a configured storage directory could swap a checked entry or `.key` for a link after the check and make a read follow it to another file, or plant a FIFO that made `list` and `retrieve` hang. Every entry, `.key` and `.k.r` read now opens the path once with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, checks that the opened handle is a regular file, and reads through that handle, as the TypeScript `FileBackend` already does. On Windows the path must be a regular file when inspected without following it (not a symbolic link or junction), and the handle opened afterwards must be that same file. Reads are capped: 1024 bytes for a `.key` and 16 MiB for an entry, checked before anything is read. A link (dangling or not), directory, FIFO, socket or device at an entry name now makes `retrieve` fail promptly with a `FilesystemError` (code `ELOOP`), and `list` omits it. The config directory's `.keys.wrap` and `keys.enc` are still read through links. The check that guards creating `.keys.wrap` no longer follows links or blocks on FIFOs in `signing/`; it treats a link or special file there as a record that needs the key.

**If you use the CLI or the SDK with a dotfiles manager:** a store entry or `.key` that is a symbolic link (for example one managed by GNU Stow or chezmoi) is now refused. `vaultkeeper retrieve` fails with `ELOOP`, and `list` leaves the entry out. To fix it, replace the link with a copy of the file it points to, or configure the tool to copy that file instead of linking it.

**Breaking for custom hosts:**

- **Rust:** `HostPlatform::read_regular_file(path, max_len)` is now a required trait method, so a custom Rust host fails to compile until it implements it.
- **WASM:** a custom host object without the optional `readRegularFile(path, maxBytes)` method gets a `FilesystemError` with code `ENOTSUP` from file-store reads instead of a read that follows links.
- **What the method must do:** open the path without following a link, without blocking and without acquiring a controlling terminal. Check that the opened handle is a regular file of at most `maxBytes` bytes, and read through that handle. Reject with `code: 'ENOENT'` for a missing path, `code: 'ELOOP'` for a link or any other non-regular file, and `code: 'EFBIG'` for a larger file.
- **Hosts without links:** a host whose storage has no links or special files, such as an in-memory test double, can delegate to `readFile`.
- **Built-in hosts:** the native CLI host and `createNodeHost()` implement it. A host spread from `createNodeHost()` that overrides `readFile` should override `readRegularFile` too.
