---
'@vaultkeeper/wasm': patch
---

The native CLI and WASM SDK now handle unusable token key state the way the TypeScript library does (#476). They refuse to open a `keys.enc` whose previous key is invalid while its grace period is still running, or whose previous key or grace expiry appears without the other, instead of silently dropping the previous key (a later rotation could then erase a key that outstanding tokens still need). They report a directory at `keys.enc` or `.keys.wrap`, and a missing or malformed `.keys.wrap` beside an existing `keys.enc`, with the same recovery steps as the TypeScript library rather than a bare filesystem error. They also accept a fractional `gracePeriodExpiresAt`, which older TypeScript versions wrote, by rounding it up; before, such a store could not be opened until the TypeScript library next rotated the key. A negative or non-numeric `gracePeriodExpiresAt` is invalid key state.
