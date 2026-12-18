---
'@vaultkeeper/wasm': minor
---

Require an acknowledged keeper audit record and a final key and expiry check before native `run --token` or `exec` releases a sealed secret. Finite tokens retain their existing cross-process use limits, including when an admitted launch fails. Add a Rust authorization path for native launchers that does not expose a readable capability handle.
