---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': patch
---

Refuse hard-linked file-store records and key files, including when replacing or deleting a record. The refusal explains how to locate the second name and recover the affected file. Operations wait for an active writer to finish removing its staging link before using a newly published file.
