---
'@vaultkeeper/wasm': minor
---

Require keeper audit acknowledgement for stored and sealed secret reads. The Node host appends to its private `keeper-audit-node.jsonl`, separate from the native CLI audit log. On Windows, privacy relies on the vault directory's protection. The synchronous secret accessor now checks token expiry before releasing plaintext.

Breaking for custom WASM hosts: implement `recordAudit(line: string): true` and acknowledge synchronously only after persisting the record. Missing or failed acknowledgement refuses secret release.
