---
'@vaultkeeper/wasm': minor
---

Honor the configured file backend storage path for secret operations.
Propagate inaccessible configuration errors instead of silently using the default store.
Keep signing entries separate when a configured directory resolves to the vault's signing store.
Keep existing credentials accessible when the signing directory moves or becomes inaccessible,
while preserving authenticated signing envelopes left in configured or implicit file stores.
