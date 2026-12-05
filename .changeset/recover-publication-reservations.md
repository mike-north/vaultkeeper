---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Publish persistent keys by hard link without taking the `.vkl` publication lock, since a hard link is already an atomic create-if-absent. The lock now only serializes the rename fallback on filesystems without hard links. A linker that finds the lock held waits for it and then keeps its key only if the destination still holds it, so a writer that renamed over it in the meantime wins for both. The native CLI's rename fallback also refuses to replace an existing file on Linux (`renameat2`) and macOS (`renamex_np`).

Recover that lock from a writer that has exited (including one not yet reaped) or whose PID Linux or macOS has reused, in the same boot: on Linux the same boot ID and PID namespace, on macOS the same machine and boot session (`kern.bootsessionuuid`). A lock recorded under another boot or PID namespace is never reclaimed automatically, even on a machine with the same machine ID, because cloned VMs and container images share one. Locks written by earlier versions on macOS, which recorded no boot session, are likewise never reclaimed automatically. On Windows the owner scope is the `MachineGuid` alone, so two cloned Windows VMs sharing one volume without hard links are not told apart: one can reclaim a lock the other still holds when no process with that PID runs locally.

Waiting for the lock now uses a 10-second wall-clock budget with jittered backoff, like the revocation-state lock. A lock that stays held fails with a typed filesystem error (`permission: 'lock'`, code `EEXIST`) that names the `.vkl` path and the owner's PID and scope, and says the lock can be deleted when no vaultkeeper process is using that directory. Lock markers are read without following symlinks or blocking on a FIFO or other special file, and are capped at 256 bytes.

Preserve first-time file storage at the macOS path limit and keep built-in WASM rename fallback writes within the bridge's key-byte lifetime.
