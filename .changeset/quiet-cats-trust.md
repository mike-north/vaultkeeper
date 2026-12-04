---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': patch
---

Serialize trust-manifest updates across processes so independent approvals survive and conflicting first-use approvals require explicit reapproval.
Resolve WASM manifest locks and wrapping-key publication through filesystem aliases, and create native approval directories with owner-only permissions.
Use the same trust manifest and lock from TypeScript when the config path traverses a symlink.
Merge batches of explicit trust approvals with the latest manifest so stale snapshots preserve existing hashes and trust tiers.
Keep each trust update in the resolved directory protected by its lock, even if the config symlink is retargeted. Custom WASM hosts return that directory with their lock release callback.
The native CLI creates owner-only trust locks on Unix and recovers locks held by exited Windows processes even when their process handles are still open.
