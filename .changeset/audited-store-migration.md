---
'vaultkeeper': patch
---

The native `vaultkeeper migrate` command now records an audit entry before it reads or changes the store, and refuses to run when the entry cannot be written.
