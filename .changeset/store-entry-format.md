---
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
---

File store entries are now versioned (`v2:`) and bound to the id they were written for, so an entry
that is moved or copied under another name no longer opens. Entries from earlier versions are
upgraded by a forward-only migrator; reading an older entry fails with an instruction to
migrate. The migrate command follows in a later release. The migrator lives in the new `vaultkeeper-store-format` crate, which has no file IO.
