---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Make taking over an abandoned `keys.enc.lock` atomic, so a lease or key revocation that reports success is never lost (#459, #472, #473). Before, several writers waiting on a lock left by a crashed process could each delete what they had judged stale, and one could delete the lock a new writer had just created, letting two writers update key state at once. Now a waiter renames the stale lock to a name only it uses (only one waiter can move a given file), deletes what it moved only if that file is itself stale, and otherwise puts it back. Each lock now holds `<epoch ms>-<random nonce>`, so two writers' locks are never identical; a writer reads its lock back after creating it, and treats another writer's lock as contention. Releasing the lock also renames it aside first and removes it only if it is the releaser's own, so a writer that stalls while releasing can no longer remove the lock of a writer that took over from it. This applies to the native CLI, the TypeScript library and the WASM SDK, which share the lock.

**Compatibility:** current readers still accept the bare-timestamp lock older releases wrote. Releases since the empty-lock reclaim judge the new lock by its file's modification time, so they still take over a stale one; older releases never take it over and time out instead, until a current writer reclaims it.

**Custom hosts:** the lock now relies on `rename_file` (WASM: `renameFile`) being a genuine atomic rename that fails when the source no longer exists, as both bundled hosts already do.

**Remaining limit:** a writer that passes its final ownership check and then stalls for more than 30 seconds before saving `keys.enc` (for example, a suspended process) can still overwrite the update of the writer that took over from it. Closing that needs an OS file lock held across the save.
