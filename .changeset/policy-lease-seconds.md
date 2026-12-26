---
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
---

Accept an optional vault-wide lease lifetime, `policy.leaseSeconds`, in the configuration and validate it on load: a whole number from 1 through 31,536,000, with unknown `policy` fields refused. `VaultConfig` carries the value in both packages. The value is validated but not yet applied to issued tokens; token lifetimes still come from `defaults.ttlMinutes` or the `ttlMinutes` setup option.
