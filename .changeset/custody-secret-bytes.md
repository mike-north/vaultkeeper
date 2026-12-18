---
'@vaultkeeper/wasm': minor
---

Rust backends now accept `&SecretValue` and return `SecretValue`, which owns bytes and erases them on drop. Use `SecretValue::from` to wrap an input and `as_bytes` to borrow a retrieved value. Binary-capable backends preserve arbitrary bytes in their existing storage formats. The CLI and JavaScript SDK still take and return text.
