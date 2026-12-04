---
'vaultkeeper': patch
'@vaultkeeper/wasm': patch
---

Publish persistent keys by hard link without taking the `.vkl` publication lock, since a hard link is already an atomic create-if-absent. The lock now only serializes the rename fallback on filesystems without hard links. Recover that lock from a writer that has exited (including one not yet reaped) or whose PID Linux or macOS has reused, in the same PID namespace and boot. A lock recorded under another boot or PID namespace is never reclaimed automatically, even on a machine with the same machine ID, because cloned VMs and container images share one.

Waiting for the lock now uses a 10-second wall-clock budget with jittered backoff, like the revocation-state lock. A lock that stays held fails with a typed filesystem error (`permission: 'lock'`, code `EEXIST`) that names the `.vkl` path and the owner's PID and scope, and says the lock can be deleted when no vaultkeeper process is using that directory. Lock markers are read without following symlinks and are capped at 256 bytes.

Preserve first-time file storage at the macOS path limit and keep built-in WASM rename fallback writes within the bridge's key-byte lifetime.
