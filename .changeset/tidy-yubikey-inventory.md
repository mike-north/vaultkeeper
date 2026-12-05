---
'vaultkeeper': minor
'@vaultkeeper/wasm': minor
---

Derive the YubiKey inventory from the record files, so it stays consistent after concurrent stores or a failed `metadata.json` update. The index is still rewritten as a best-effort hint for older readers, but it is never read for membership. A record is recognized by its envelope version marker, so a truncated `2:` or `3:` record is still listed and can be deleted. Retired `1:` records are listed so cleanup can find them, but reads still refuse them.

IDs whose UTF-8 filename could have several JavaScript spellings (they contain U+FFFD, or in TypeScript an unpaired surrogate) are now stored in a version `3` envelope that authenticates the exact UTF-16LE ID. The file is named `<hex>.vk3`, or `id-<SHA-384 hex>.enc` for long IDs. Older readers must upgrade to read version `3` records. Rust reports a TypeScript-only unpaired-surrogate record instead of dropping it. Upgrade every writer together for IDs that contain U+FFFD or unpaired surrogates. If an older client rewrites the legacy record after a newer one has upgraded the ID, reads and stores of that ID refuse with a `DecryptionError` naming the ambiguous generations, because neither copy is known to be current. Deleting the ID removes both copies.

When a record cannot be read or identified, `list()` finishes the scan and then throws the new `InventoryIncompleteError` (code `inventory-incomplete`). The error carries the identified `ids` and the unreadable `paths`. Record-named files that cannot be attributed are reported this way too: a file shorter than a version marker, a hashed file whose ID belongs at a compact name, and a compact-shaped name that is not the canonical spelling of its ID. Delete can remove a legacy record whose spelling is ambiguous.

Records and the `metadata.json` hint are staged in owner-only (`0600`) files, flushed, and published by atomic rename. Volumes that do not support flushing still publish atomically: Windows `ERROR_INVALID_FUNCTION` and `ERROR_NOT_SUPPORTED` in the native CLI, and the `EISDIR` that libuv reports for `ERROR_INVALID_FUNCTION` in Node, are tolerated alongside the existing unix codes.

`@vaultkeeper/wasm`: custom hosts gain an optional `listDirForLowercaseLookup(path, include)`. YubiKey inventory requires it, and a host without it fails closed with a `FilesystemError` of code `ENOTSUP`. The Node host implements it. The native CLI's directory listing now reports per-entry errors instead of skipping them.
