---
'@vaultkeeper/wasm': minor
---

Record native profile and `--set` secret reads in an owner-only audit file. A native run with profile entries stops before launch if the keeper cannot record a read or verify required presence. The Rust profile resolver now takes a keeper with an audit sink.
