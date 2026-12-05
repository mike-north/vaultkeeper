---
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
---

Derive the YubiKey inventory from the record files, so it stays consistent after concurrent stores or a failed `metadata.json` update. The index is still rewritten as a best-effort hint for older readers, but it is never read for membership. A record is recognized by its envelope version marker, so a truncated `2:` or `3:` record is still listed and can be deleted. Retired `1:` records are listed so cleanup can find them, but reads still refuse them.

IDs whose UTF-8 filename could have several JavaScript spellings (they contain U+FFFD, or in TypeScript an unpaired surrogate) are now stored in a version `3` envelope that authenticates the exact UTF-16LE ID. The file is named `<hex>.vk3`, or `id-<SHA-384 hex>.enc` for long IDs. Older readers must upgrade to read version `3` records. Rust reports a TypeScript-only unpaired-surrogate record instead of dropping it.

When a record cannot be read or identified, `list()` finishes the scan and then throws the new `InventoryIncompleteError` (code `inventory-incomplete`). The error carries the identified `ids` and the unreadable `paths`. Delete can remove a legacy record whose spelling is ambiguous.

Records are staged in owner-only (`0600`) files, flushed, and published by atomic rename.

`@vaultkeeper/wasm`: custom hosts gain an optional `listDirForLowercaseLookup(path, include)`. YubiKey inventory requires it, and a host without it fails closed with a `FilesystemError` of code `ENOTSUP`. The Node host implements it. The native CLI's directory listing now reports per-entry errors instead of skipping them.
