---
'vaultkeeper': minor
'@vaultkeeper/cli': minor
'@vaultkeeper/wasm': minor
---

Serialize trust-manifest updates across processes so independent approvals survive and conflicting first-use approvals require explicit reapproval.
Resolve WASM manifest locks and wrapping-key publication through filesystem aliases, and create native approval directories with owner-only permissions.
Use the same trust manifest and lock from TypeScript when the config path traverses a symlink.
Merge batches of explicit trust approvals with the latest manifest so stale snapshots preserve existing hashes and trust tiers.
Keep each trust update in the resolved directory protected by its lock, even if the config symlink is retargeted. Custom WASM hosts return that directory with their lock release callback.
The native CLI creates owner-only trust locks on Unix and recovers locks held by exited Windows processes even when their process handles are still open.

**Behaviour changes for custom hosts and mixed versions:**
- A custom Rust `HostPlatform`, or a custom `WasmHostPlatform` without `lockTrustManifest`, now fails first-use trust approval with `LockingNotSupported` instead of writing the manifest without a lock.
- `save_manifest` (Rust) now merges approvals into the latest manifest rather than replacing it, so it can no longer remove trusted hashes or change an existing trust tier.
- Older SDKs and CLIs that share the same config directory still write the manifest without the lock.
