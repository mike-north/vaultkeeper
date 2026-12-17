---
'@vaultkeeper/wasm': patch
---

Native signing lease issuance now requires an acknowledged audit record before inspecting a signing key. Capability probes cannot prove human approval. Rust signing uses a single-attempt lease handle and rechecks the key, expiry, and revocation before releasing a signature. Rust callers using the raw detached-JWS helper should migrate to `VaultKeeper::sign_with_handle`.
