---
'@vaultkeeper/wasm': minor
'vaultkeeper': patch
---

Honor the configured file backend storage path for secret operations.
Propagate inaccessible configuration errors instead of silently using the default store.
Keep signing entries separate when a configured directory resolves to the vault's signing store.
Keep existing credentials accessible when the signing directory moves or becomes inaccessible,
while preserving authenticated signing envelopes left in configured or implicit file stores.
Read, list, update, and delete the secret-only filenames emitted by the Rust file backend so
configured stores remain interoperable between the WASM and TypeScript packages without exposing
or deleting same-name native signing identities.
