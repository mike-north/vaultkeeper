---
'@vaultkeeper/wasm': patch
---

Add a Unix socket daemon API to the Rust keeper crate with protocol negotiation and instance status.
Protocol v1 clients send one length-prefixed JSON request and half-close their write side before reading the reply.
The transport rejects trailing bytes and ambiguous JSON, and the Rust client validates the reply against the request.
