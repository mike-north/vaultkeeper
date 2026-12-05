---
'@vaultkeeper/wasm': minor
---

On Unix, the Node/WASM SDK and the native CLI now create new persistent key files with owner-only (`0600`) mode bits, verified before any key bytes are written. ACL handling differs by operation, as described below. Both hosts' `write_file` (used for the file backend's `file/.key`, and also for config, profiles, the trust manifest, YubiKey metadata and secret entries) now writes a fresh staging file, flushes it to disk, and atomically renames it over the destination. A failed or interrupted write preserves the previous file, and readers holding an older permissive file descriptor can only see its original bytes.

On macOS, files published by `write_file`, including `file/.key`, are created without inheriting ACL grants from the storage directory. The wrapping key (`.keys.wrap`) and signing keys are published without replacing an existing file. They get the same verified `0600` mode, but their ACLs are not cleared, so on macOS they can still inherit an ACL entry from the storage directory.

**Behaviour changes (native CLI and Node/WASM SDK):**

- Because `write_file` now replaces the destination by rename, an existing file owned by another user is replaced by one owned by the writing user.
- A symlinked destination (for example a dotfile-managed `config.json`) is still written through: the file at the link's target is replaced and the link is kept. As with Linux's `fs.protected_symlinks`, a link inside a sticky, world-writable directory such as `/tmp` is refused with `FilesystemError` naming the link unless it is owned by the writing user, by root, or by the directory's owner. As on Linux, a chain of up to 40 links resolves.
- Replacing by rename breaks hard links: other names for the old file keep the old contents.
- A destination that is a single-file bind mount (for example a `config.json` mounted into a Docker container) can no longer be written; the rename fails with `EBUSY`. Mount its directory instead.
- On macOS, every `write_file` (not only key writes) runs `/bin/chmod -N` to clear inherited ACLs from its private staging directory. Under Node's `--permission` model, the SDK therefore needs `--allow-child-process` on macOS, or all of these writes fail with `FilesystemError`.

With Node's permission model enabled, the SDK applies the required mode through the vault's filesystem write grant when Node disables descriptor-based `chmod`. Node's permission model also disables `fsync`, so under `--permission` staged files are renamed into place without being flushed first. Both hosts do the same on filesystems that reject `fsync` (`EINVAL`, `ENOSYS`, `ENOTSUP`).
