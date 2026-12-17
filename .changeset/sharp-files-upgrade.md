---
'vaultkeeper': minor
'@vaultkeeper/cli': minor
'@vaultkeeper/wasm': minor
'@vaultkeeper/cli-test-helpers': patch
---

Stop older writers and upgrade file store entries with `vaultkeeper migrate --offline`. Add `--dry-run` to preview the authenticated counts. The TypeScript and Rust APIs use the same forward-only format implementation and the same exclusive lock as store and delete. Migration retains encrypted originals until replacements have been read back and verified, then removes backups before reporting success. A retry recovers interrupted upgrades, and deletion refuses while backups remain.
