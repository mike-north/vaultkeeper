---
'vaultkeeper': minor
'@vaultkeeper/cli': minor
'@vaultkeeper/wasm': minor
'@vaultkeeper/cli-test-helpers': patch
---

Stop older writers and upgrade file store entries with `vaultkeeper migrate --offline`. Add `--dry-run` to preview the authenticated counts. The TypeScript and Rust APIs share a recoverable store lock. Ordinary mutations wait for the current holder, and a competing migration reports a busy store. Migration authenticates replacements from disk before removing the encrypted originals. A retry recovers an interrupted upgrade. A successful deletion removes recovery copies of the requested secret.
