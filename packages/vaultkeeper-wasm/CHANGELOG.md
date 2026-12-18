# @vaultkeeper/wasm

## 0.8.0

### Minor Changes

- [#550](https://github.com/mike-north/vaultkeeper/pull/550) [`485b7c7`](https://github.com/mike-north/vaultkeeper/commit/485b7c727f18ce54c7a103ce1ee7a643f03ef125) Thanks [@mike-north](https://github.com/mike-north)! - The native CLI and WASM SDK require keeper audit acknowledgement before storing or deleting a secret or creating or rotating a vault key. The native CLI also records backend capability probes. Emergency key and lease revocations remain available when recording fails. Rust embedders can use `VaultKeeper::init_governed` to enable keeper audit admission for key management.

- [#549](https://github.com/mike-north/vaultkeeper/pull/549) [`b5295ec`](https://github.com/mike-north/vaultkeeper/commit/b5295eccb3e92ff8b002ff8033ed8e2677c7aa78) Thanks [@mike-north](https://github.com/mike-north)! - Native signing lease issuance now requires an acknowledged audit record before inspecting a signing key. Capability probes cannot prove human approval. Rust signing uses a single-attempt lease handle and rechecks the key, expiry, and revocation before releasing a signature. Rust callers using the raw detached-JWS helper should migrate to `VaultKeeper::sign_with_handle`.

- [#541](https://github.com/mike-north/vaultkeeper/pull/541) [`62ceed9`](https://github.com/mike-north/vaultkeeper/commit/62ceed92e58243d87b97682ce7f315cec8581e3a) Thanks [@mike-north](https://github.com/mike-north)! - Rust custody callers can retrieve, write, delete, or sign and receive any presence evidence from that operation alongside its result. YubiKey reads and writes report a touch when the successful challenge-response reported waiting for one.

- [#536](https://github.com/mike-north/vaultkeeper/pull/536) [`d97dab3`](https://github.com/mike-north/vaultkeeper/commit/d97dab321e335131be08a8047d6d1ace94db85a5) Thanks [@mike-north](https://github.com/mike-north)! - Rust backends now accept `&SecretValue` and return `SecretValue`, which owns bytes and erases them on drop. Use `SecretValue::from` to wrap an input and `as_bytes` to borrow a retrieved value. Binary-capable backends preserve arbitrary bytes in their existing storage formats. The CLI and JavaScript SDK still take and return text.

- [#503](https://github.com/mike-north/vaultkeeper/pull/503) [`3a6ca5f`](https://github.com/mike-north/vaultkeeper/commit/3a6ca5f7111c69aff3c9aaac1194c7419d50a806) Thanks [@mike-north](https://github.com/mike-north)! - Open vaults now pick up token-key changes from other processes. Authorization refuses tokens sealed with revoked keys, and minting uses the replacement key. Rotation still honors its configured grace period. Token operations fail if the vault cannot verify the persisted keys.

  On macOS, rotation and revocation publish replacement key state from a private staging directory with inherited ACLs cleared.

  WASM callers must use `await vault.authorize(jwe)`. Custom WASM hosts must implement `fileFingerprint`, returning `{ dev, ino, size, mtimeNs }` as bigints or `undefined` when the file is absent. `createNodeHost()` supplies it. The raw WASM bindings `resolveSecretClaims` and `releaseHandle` can return an authorization error while a token operation holds the vault. Await the pending operation before retrying.

  Rust callers pass their host and await `VaultKeeper::authorize`, use a mutable vault for `setup`, and provide `HostPlatform::file_fingerprint` with a `FileFingerprintStatus` result for persisted token keys. `resolve_profile` takes mutable `ResolveOptions` with the vault and host so every profile lease checks for key changes before issuance. On a persisted vault, the next token operation reloads disk state and discards unpublished edits made through `key_manager_mut()`.

- [#544](https://github.com/mike-north/vaultkeeper/pull/544) [`267c9ed`](https://github.com/mike-north/vaultkeeper/commit/267c9ede1e06a02eb786800e199de08a4dfa0b07) Thanks [@mike-north](https://github.com/mike-north)! - Record native profile and `--set` secret reads in an owner-only audit file. A native run with profile entries stops before launch if the keeper cannot record a read or verify required presence. The Rust profile resolver now takes a keeper with an audit sink.

- [#551](https://github.com/mike-north/vaultkeeper/pull/551) [`3495a29`](https://github.com/mike-north/vaultkeeper/commit/3495a2908bfe8883e15137ce25bb992416b74cd7) Thanks [@mike-north](https://github.com/mike-north)! - Require the Rust keeper to acknowledge audit decisions for TypeScript secret writes, deletions, existence checks, and backend capability probes. The TypeScript SDK uses the new WASM host custody API with the application's existing backend. Restore a writable, owner-only Node audit log if a request is refused because its decision could not be recorded.

- [#545](https://github.com/mike-north/vaultkeeper/pull/545) [`69f95d0`](https://github.com/mike-north/vaultkeeper/commit/69f95d08554b874ef16f417020307a2e13e40b9c) Thanks [@mike-north](https://github.com/mike-north)! - Require an acknowledged keeper audit record and a final key and expiry check before native `run --token` or `exec` releases a sealed secret. Finite tokens retain their existing cross-process use limits, including when an admitted launch fails. Add a Rust authorization path for native launchers that does not expose a readable capability handle.

- [#539](https://github.com/mike-north/vaultkeeper/pull/539) [`6c72d5f`](https://github.com/mike-north/vaultkeeper/commit/6c72d5fa3ce87d6c853f1424781e6c07cdce1235) Thanks [@mike-north](https://github.com/mike-north)! - Stop older writers and upgrade file store entries with `vaultkeeper migrate --offline`. Add `--dry-run` to preview the authenticated counts. The TypeScript and Rust APIs share a recoverable store lock. Ordinary mutations wait for the current holder, and a competing migration reports a busy store. Migration authenticates replacements from disk before removing the encrypted originals. A retry recovers an interrupted upgrade. A successful deletion removes recovery copies of the requested secret.

- [#516](https://github.com/mike-north/vaultkeeper/pull/516) [`111178e`](https://github.com/mike-north/vaultkeeper/commit/111178e86ae2e002838dab373cc7087887aa4308) Thanks [@mike-north](https://github.com/mike-north)! - File store entries are now versioned (`v2:`) and bound to the id they were written for, so an entry
  that is moved or copied under another name no longer opens. Entries from earlier versions are
  upgraded by a forward-only migrator; reading an older entry fails with an instruction to
  migrate. The migrate command follows in a later release. The migrator lives in the new `vaultkeeper-store-format` crate, which has no file IO.

- [#513](https://github.com/mike-north/vaultkeeper/pull/513) [`979f965`](https://github.com/mike-north/vaultkeeper/commit/979f9658c27415ccb024b7308b86f1aa85874b85) Thanks [@mike-north](https://github.com/mike-north)! - File store keys are now wrapped under a passphrase (Argon2id, AES-256-GCM) instead of resting as a
  plain key file. Set `VAULTKEEPER_PASSPHRASE` to create and open stores; the TypeScript library, the
  native CLI and the WASM SDK read the same wrapped format. A plain key file is accepted only with
  `VAULTKEEPER_DEV_PLAIN_KEY=1` (development), and `doctor` warns when it is set. Existing plain key
  files need that flag until they are re-created under a passphrase. A missing or wrong passphrase
  raises `BackendLockedError`.

- [#546](https://github.com/mike-north/vaultkeeper/pull/546) [`cc8d1dd`](https://github.com/mike-north/vaultkeeper/commit/cc8d1ddc6aeb5c077752aef3c244f8fc99fdcfe4) Thanks [@mike-north](https://github.com/mike-north)! - Require keeper audit acknowledgement for stored and sealed secret reads. The Node host appends to its private `keeper-audit-node.jsonl`, separate from the native CLI audit log. On Windows, privacy relies on the vault directory's protection. The synchronous secret accessor now checks token expiry before releasing plaintext.

  Breaking for custom WASM hosts: implement `recordAudit(line: string): true` and acknowledge synchronously only after persisting the record and its directory entry. Missing or failed acknowledgement refuses secret release. The Node host refuses if it cannot open the audit directory for syncing; Node's permission model disables fsync, and Windows does not sync directories.

### Patch Changes

- [#539](https://github.com/mike-north/vaultkeeper/pull/539) [`6c72d5f`](https://github.com/mike-north/vaultkeeper/commit/6c72d5fa3ce87d6c853f1424781e6c07cdce1235) Thanks [@mike-north](https://github.com/mike-north)! - Bound waits for stalled file-store locks and preserve transaction errors during cleanup.

- [#539](https://github.com/mike-north/vaultkeeper/pull/539) [`6c72d5f`](https://github.com/mike-north/vaultkeeper/commit/6c72d5fa3ce87d6c853f1424781e6c07cdce1235) Thanks [@mike-north](https://github.com/mike-north)! - Keep file store writes and deletes working at the path limit when no migration backup exists.

- [#504](https://github.com/mike-north/vaultkeeper/pull/504) [`cf6ad6f`](https://github.com/mike-north/vaultkeeper/commit/cf6ad6f1e88d2b2f9430dd9c9701af2563223e64) Thanks [@mike-north](https://github.com/mike-north)! - Protect macOS key publication from inherited read permissions. When ACL removal fails, Vaultkeeper explains how to restore private writes. Both CLIs and Node SDKs offer an explicit opt-in that continues with a warning when ACL removal is unavailable.

- [#543](https://github.com/mike-north/vaultkeeper/pull/543) [`776e9dc`](https://github.com/mike-north/vaultkeeper/commit/776e9dcf3ca5e6432b6cb9dd2f0e51be2e29143f) Thanks [@mike-north](https://github.com/mike-north)! - Include the keeper crate in coordinated Rust releases and track its public API.

- [#528](https://github.com/mike-north/vaultkeeper/pull/528) [`eb956ca`](https://github.com/mike-north/vaultkeeper/commit/eb956cae45740095df14994944e21079cee4c9e5) Thanks [@mike-north](https://github.com/mike-north)! - Refuse hard-linked file-store records and key files, including when replacing or deleting a record. The refusal explains how to locate the second name and recover the affected file. Operations wait for an active writer to finish removing its staging link before using a newly published file.

- [#539](https://github.com/mike-north/vaultkeeper/pull/539) [`6c72d5f`](https://github.com/mike-north/vaultkeeper/commit/6c72d5fa3ce87d6c853f1424781e6c07cdce1235) Thanks [@mike-north](https://github.com/mike-north)! - Report file store lock release and interrupted migration cleanup failures.

- [#502](https://github.com/mike-north/vaultkeeper/pull/502) [`5d0cce5`](https://github.com/mike-north/vaultkeeper/commit/5d0cce5765a28d71385d77b69f6bec5144968fff) Thanks [@mike-north](https://github.com/mike-north)! - Deleting a secret stored alongside signing identities now clears its older encrypted copy before removing the replacement. Restoring a previous file-store key can no longer recover that deleted secret. Envelopes that authenticate as signing identities are preserved.

  Deletion now leaves both entries intact when the signing wrapping key cannot be read or unlocked, and explains how to retry.

  Missing or invalid signing wrapping material also blocks deletion of an ambiguous older envelope, while entries proven to be secrets or invalid envelopes can still be removed.

- [#518](https://github.com/mike-north/vaultkeeper/pull/518) [`62f52c7`](https://github.com/mike-north/vaultkeeper/commit/62f52c7b79c7ac7adefde6989ac17d9b56aa163f) Thanks [@mike-north](https://github.com/mike-north)! - New native file-backend signing identities are now stored at the signing-only `.sig` name. Secret deletion and storage can no longer remove or overwrite an identity whose enrollment succeeded during the same-name operation. Existing identities stored at `.enc` remain readable, and enrollment continues to refuse existing, unknown, or damaged entries there.

  Releases older than this one can still publish a new identity at `.enc`, where the race remains. `vaultkeeper` before 0.10.0, `@vaultkeeper/cli` before 0.4.0 and `@vaultkeeper/wasm` before 0.6.0 cannot read identities stored at `.sig`.

- [#535](https://github.com/mike-north/vaultkeeper/pull/535) [`e09ed96`](https://github.com/mike-north/vaultkeeper/commit/e09ed96369ef978ec3dc802b2d572845f9710e4c) Thanks [@mike-north](https://github.com/mike-north)! - Signing backends report which signing suites they support and refuse others before creating a key.

- [#534](https://github.com/mike-north/vaultkeeper/pull/534) [`29d5cb8`](https://github.com/mike-north/vaultkeeper/commit/29d5cb81a687225685900b77c49612bc53a56056) Thanks [@mike-north](https://github.com/mike-north)! - Publish a standalone Rust crate for Vaultkeeper backends and their host interfaces. Existing Rust imports through `vaultkeeper-core` continue to work.

- [#514](https://github.com/mike-north/vaultkeeper/pull/514) [`6579560`](https://github.com/mike-north/vaultkeeper/commit/657956086ca2e8c941b16b0b1b8c5b41825d5f94) Thanks [@mike-north](https://github.com/mike-north)! - A process now derives a passphrase-wrapped store key once and reuses it while the key file and passphrase are unchanged, so listing a large file store no longer repeats the Argon2id derivation for every entry.

- [#538](https://github.com/mike-north/vaultkeeper/pull/538) [`d8ebb24`](https://github.com/mike-north/vaultkeeper/commit/d8ebb242f15dcfcd23bdd80420ed03527e750317) Thanks [@mike-north](https://github.com/mike-north)! - Prevent key repair on hosts that cannot atomically replace the key file.

- [#501](https://github.com/mike-north/vaultkeeper/pull/501) [`bf94c3c`](https://github.com/mike-north/vaultkeeper/commit/bf94c3c3c268d5a0a5a993122c941a3f98e5cf0a) Thanks [@mike-north](https://github.com/mike-north)! - Explain how to resolve an unavailable native vault file lock, including an inactive NFS lock service or an exhausted lock table.

- [#548](https://github.com/mike-north/vaultkeeper/pull/548) [`c2ebf77`](https://github.com/mike-north/vaultkeeper/commit/c2ebf77eaa96109c5f7dc14c7daa05b70ea80f7b) Thanks [@mike-north](https://github.com/mike-north)! - Allow native governed launches to continue after an interrupted audit append while preserving the fragment and separating later records.

## 0.7.0

### Minor Changes

- [#480](https://github.com/mike-north/vaultkeeper/pull/480) [`a185992`](https://github.com/mike-north/vaultkeeper/commit/a185992068206f192901effa3ef237dad5d7dc5c) Thanks [@mike-north](https://github.com/mike-north)! - Make taking over an abandoned `keys.enc.lock` atomic, so a lease or key revocation that reports success is far less likely to be lost, and cannot be lost between native CLI processes (#459, #472, #473; see the remaining limit below). Before, several writers waiting on a lock left by a crashed process could each delete what they had judged stale, and one could delete the lock a new writer had just created, letting two writers update key state at once. Now a waiter renames the stale lock to a name only it uses (only one waiter can move a given file), deletes what it moved only if that file is itself stale, and otherwise puts it back. Each lock now holds `<epoch ms>-<random nonce>`, so two writers' locks are never identical; a writer reads its lock back after creating it, and treats another writer's lock as contention. Releasing the lock reads it first and never touches another writer's lock; the releaser's own lock is renamed aside and removed only if it is still the releaser's, so a writer that stalls while releasing can no longer remove or move the lock of a writer that took over from it. A writer that gives up a lock leaves a small tombstone file (`keys.enc.lock.<nonce>.gone`), so a lock put back after its holder left is reclaimed at once instead of blocking writers for 30 seconds; leftover aside files, tombstones and lock-creation staging files are cleaned up automatically once stale, without ever following a symbolic link (custom hosts' `file_modified_ms` / WASM `fileModifiedMs` should report nothing for anything other than a regular file, as both bundled hosts now do). This applies to the native CLI, the TypeScript library and the WASM SDK, which share the lock.

  **Compatibility:** these guarantees hold only once every process that writes to the same config directory (CLI, TypeScript library, WASM SDK) runs this release; an older writer still deletes the lock by path. Current readers still accept the bare-timestamp lock older releases wrote. Releases since the empty-lock reclaim judge the new lock by its file's modification time, so they still take over a stale one.

  **Downgrading:** releases before the empty-lock reclaim never take over the new lock format and tell you not to delete the lock by hand. If you downgrade to one of them and a process crashed while holding the lock, make sure no vaultkeeper process is running and remove `keys.enc.lock` (and any `keys.enc.lock.*` files) from the config directory yourself.

  **Custom hosts:** the lock now relies on `rename_file` (WASM: `renameFile`) being a genuine atomic rename that fails when the source no longer exists, as both bundled hosts already do. A Rust host must declare this with the new `HostPlatform::supports_atomic_rename()` (default `false`); without it, key rotation, key revocation and lease revocation fail with `LockingNotSupported` rather than run the lock on the non-atomic default `rename_file`. WASM hosts that provide `renameFile` need no change.

  **Native CLI writers now also take an OS file lock:** around the whole update, the native CLI holds an operating-system lock (`flock` on Unix, `LockFileEx` on Windows) on a new file `keys.enc.oslock` beside `keys.enc`. It is created once (owner-only) and never deleted; do not remove it. The OS releases it when a process exits or crashes, so it never needs cleanup. The file is kept owner read-write (`0600`) even under a restrictive umask. Two native CLI processes on the same machine therefore never update key state at the same time, and no update between them can be lost, on filesystems where these locks are honoured across processes (not, for example, NFS mounted with `local_lock` or CIFS mounted with `nobrl`, where each client's lock is local; across machines, stale-lock judgement also assumes clocks within 30 seconds of each other). Because the OS lock is never taken over, a native CLI process that is stalled but still alive while updating key state now blocks other native CLI writers until it finishes or exits; each of them fails cleanly with a lock timeout after 10 seconds rather than taking over after 30. Custom Rust hosts can opt in by implementing the new `HostPlatform::try_lock_exclusive` (default: not supported, which keeps the previous behaviour). On a filesystem without OS locks (`EOPNOTSUPP`, `ENOSYS`) the native CLI falls back to `keys.enc.lock` alone; a transient `ENOLCK` (full lock table, unreachable NFS lock manager) fails the update instead of silently dropping the OS lock.

  **Remaining limit (#459 is closed among native CLI writers, narrowed otherwise):** the TypeScript library and the WASM SDK cannot take an OS lock from Node.js, so they use `keys.enc.lock` alone, which still excludes and is excluded by native writers. For them, the final ownership check and the save of `keys.enc` are two separate filesystem calls. A lost update does not need a long stall: ordinary preemption between them is enough if it coincides with another waiter moving the holder's lock aside by mistake and a second writer acquiring in that moment (for example, a crashed holder with three or more waiters, where a lock is recreated between a taker's last check and its rename). This is rare, and it can happen only when a TypeScript or WASM writer is involved: between two such writers, or between one of them and a native writer. Closing it there needs an OS file lock in those runtimes or a compare-and-publish primitive.

- [#479](https://github.com/mike-north/vaultkeeper/pull/479) [`4409104`](https://github.com/mike-north/vaultkeeper/commit/44091044725932986d238cd25d8ea2d324b48839) Thanks [@mike-north](https://github.com/mike-north)! - Read file-store entries and their `.key` without following links or blocking on special files in the native CLI and the WASM SDK (#467, #471). The file backend checked each entry and `.key` for links and then read it by path. A writer of a configured storage directory could swap a checked entry or `.key` for a link after the check and make a read follow it to another file, or plant a FIFO that made `list` and `retrieve` hang. Every entry, `.key` and `.k.r` read now opens the path once with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, checks that the opened handle is a regular file, and reads through that handle, as the TypeScript `FileBackend` already does. Signing keys get the same protection: `signing/` can be shared with a configured file store, so each signing operation reads its id's own `.enc` or `.sig` record the same way, and a link or FIFO planted there makes it fail promptly with `ELOOP` instead of hanging or loading another identity. On Windows the path must be a regular file when inspected without following it (not a symbolic link, junction or other name-surrogate reparse point, an `AF_UNIX` socket or an app execution alias; data reparse points such as Cloud Files placeholders and deduplicated, WOF-compressed or Azure File Sync files are still read), and the handle opened afterwards must be that same file, compared by volume serial number and 128-bit file ID (`FileIdInfo`, so ReFS is covered). A Windows file system that reports no file ID cannot pin the file, so reads there fail with `ENOTSUP` ("cannot pin file identity on this file system") rather than `ELOOP`. Windows support is compile-checked only; CI does not run it. Reads are capped: 1024 bytes for a `.key` and 16 MiB for an entry, checked before anything is read. A link (dangling or not), directory, FIFO, socket or device at an entry name now makes `retrieve` fail promptly with a `FilesystemError` (code `ELOOP`), and `list` omits it. `list` checks a secret-only entry without reading its contents. The config directory's `.keys.wrap` and `keys.enc` are still read through links. The check that guards creating `.keys.wrap` no longer follows links or blocks on FIFOs in `signing/`; it treats a link or special file there as a record that needs the key, and reports a host that cannot read without following links (`ENOTSUP`) as that error.

  **If you use the CLI or the SDK with a dotfiles manager:** a store entry or `.key` that is a symbolic link (for example one managed by GNU Stow or chezmoi) is now refused. `vaultkeeper retrieve` fails with `ELOOP`, and `list` leaves the entry out. To fix it, replace the link with a copy of the file it points to, or configure the tool to copy that file instead of linking it.

  **Breaking for custom hosts:**
  - **Rust:** `HostPlatform::read_regular_file(path, max_len)` is now a required trait method, so a custom Rust host fails to compile until it implements it.
  - **WASM:** a custom host object without the optional `readRegularFile(path, maxBytes)` method gets a `FilesystemError` with code `ENOTSUP` from file-store reads instead of a read that follows links.
  - **What the method must do:** open the path without following a link, without blocking and without acquiring a controlling terminal. Check that the opened handle is a regular file of at most `maxBytes` bytes, and read through that handle. Reject with `code: 'ENOENT'` for a missing path, `code: 'ELOOP'` for a link or any other non-regular file, and `code: 'EFBIG'` for a larger file.
  - **Hosts without links:** a host whose storage has no links or special files, such as an in-memory test double, can delegate to `readFile`.
  - **Built-in hosts:** the native CLI host and `createNodeHost()` implement it. A host spread from `createNodeHost()` that overrides `readFile` should override `readRegularFile` too.

### Patch Changes

- [#483](https://github.com/mike-north/vaultkeeper/pull/483) [`32a07cd`](https://github.com/mike-north/vaultkeeper/commit/32a07cde1dc1bbb79b5b34a62d40d7539f1ec395) Thanks [@mike-north](https://github.com/mike-north)! - The Rust file backend (native CLI and WASM SDK) now writes to a store directory near the platform path limit. When its usual stage name beside an entry is too long, it falls back to a short random hex stage name as long as the entry's own name (at least 24 bits for the shortest entry, up to 128), so it fits wherever the entry does, as the TypeScript library already does. The fallback is used only where the host creates the stage without replacing an existing file (the native CLI and the Node.js host on filesystems with hard links). On a host with only best-effort reservation (a custom WASM host without `writeFileIfAbsent`, or the native CLI on a filesystem without hard links) the store still fails with `ENAMETOOLONG` there, because two writers could pick the same short name. The native CLI and the Node.js WASM host now report `ENAMETOOLONG` only when they cannot create or link a publication stage, so this fallback can happen; failures after a file is published carry no errno code.

  On hosts with only best-effort reservation, a writer now also re-reads its (ordinary, 64-bit) stage before publishing it and picks a fresh name if another writer overwrote or already published it. This narrows the window in which an entry could receive another entry's ciphertext through a shared stage name; it does not close it.

  Known limitation: a crash between writing a compact stage and renaming it leaves an undotted stage file (encrypted, owner-only) in the store directory, which nothing removes yet. It is not listed or read as an entry.

- [#485](https://github.com/mike-north/vaultkeeper/pull/485) [`b207e1d`](https://github.com/mike-north/vaultkeeper/commit/b207e1d6f88369304752d09b9981874f659c9dd2) Thanks [@mike-north](https://github.com/mike-north)! - The native CLI and WASM SDK now handle unusable token key state the way the TypeScript library does (#476). They refuse to open a `keys.enc` whose previous key is invalid while its grace period is still running, or whose previous key or grace expiry appears without the other, instead of silently dropping the previous key (a later rotation could then erase a key that outstanding tokens still need). They report a directory at `keys.enc` or `.keys.wrap`, and a missing or malformed `.keys.wrap` beside an existing `keys.enc`, with the same recovery steps as the TypeScript library rather than a bare filesystem error. They also accept a fractional `gracePeriodExpiresAt`, which older TypeScript versions wrote, by rounding it up; before, such a store could not be opened until the TypeScript library next rotated the key. A `gracePeriodExpiresAt` that is negative, above `Number.MAX_SAFE_INTEGER` once rounded up, or not a number, and an explicit `"previous": null`, are invalid key state. The Rust config reader now rejects a `keyRotation.gracePeriodDays` above 100,000,000, like the TypeScript library, so a key rotation can no longer write a grace expiry that the next load would refuse.

- [#484](https://github.com/mike-north/vaultkeeper/pull/484) [`0c7ec68`](https://github.com/mike-north/vaultkeeper/commit/0c7ec68227f2aa82fc246c9b6666075400bf6aca) Thanks [@mike-north](https://github.com/mike-north)! - The native CLI host now settles a pending `.vkl`-guarded rename before returning key material (`.key`, `.k.r`, `.keys.wrap`, `.keys.wrap.r`, `keys.enc`), matching the WASM Node host and the TypeScript library. A native write that opened a key a linker published while another writer's rename fallback held `.vkl` could otherwise seal a record under a key that the rename then replaced, leaving the record undecryptable (#469). A lock that stays held past the wait budget fails with the typed lock error instead of returning the provisional key. A failure to take the lock while settling a key read names the `.vkl` lock rather than the key file.

  Operational note: because key reads now wait on `.vkl`, a `.vkl` lock that is never released and cannot be reclaimed automatically (for example one left by a process on another host sharing the directory) now makes key reads — `retrieve`, signing and token-state loads — wait for the 10-second budget and then fail, not only writes. Recovery is unchanged: once no vaultkeeper process is writing to that directory, delete its `.vkl` lock directory.

- [#482](https://github.com/mike-north/vaultkeeper/pull/482) [`3937836`](https://github.com/mike-north/vaultkeeper/commit/39378369f4d864ceb032c236730966fda482b929) Thanks [@mike-north](https://github.com/mike-north)! - Native `run --token` admission of a finite-use token now re-checks the persisted encryption keys after it commits the use, and refuses the token (`KeyRevoked`) if its key was revoked or rotated out meanwhile. This orders native admissions against key changes made through the TypeScript library or the WASM SDK, which cannot take the native CLI's OS-level `.token-admission.lock`. In that race the use stays spent: admission fails closed. A transient filesystem error on that re-check is retried once before failing closed.

  Native `run --token` with an unlimited-use token now also checks its encryption key against a fresh read of the persisted key state (no lock or usage ledger), so a key revoked (or rotated out of grace) after the CLI started is refused with `KeyRevoked` instead of being honoured from the startup snapshot.

## 0.6.0

### Minor Changes

- [#428](https://github.com/mike-north/vaultkeeper/pull/428) [`2abfe54`](https://github.com/mike-north/vaultkeeper/commit/2abfe5403e2998113d51fb8331a29e0b733eeb41) Thanks [@mike-north](https://github.com/mike-north)! - Honor the configured file backend storage path for secret operations.
  Propagate inaccessible configuration errors instead of silently using the default store.
  Keep signing entries separate when a configured directory resolves to the vault's signing store.
  Keep existing credentials accessible when the signing directory moves or becomes inaccessible,
  while preserving authenticated signing envelopes left in configured or implicit file stores.
  Read, list, update, and delete the secret-only filenames emitted by the Rust file backend so
  configured stores remain interoperable between the WASM and TypeScript packages without exposing
  or deleting same-name native signing identities.
  File-store entries and the file store's own key files that are symbolic links are now refused
  instead of followed (the config directory's `.keys.wrap` is still followed, as before), and entries
  are written by renaming a new file into place, so a link planted in a configured directory
  cannot redirect a secret write onto signing state elsewhere.
  Native CLI and WASM users who had `backends[].path` set were previously storing secrets in the
  default `<configDir>/file` directory, which is no longer read for them. To keep them while the
  configured directory has no `.key` of its own, copy `.key` from `<configDir>/file` into it, then
  move each `<hex-id>.enc` there under the secret-only name `<hex-id>.sec`, never replacing an
  existing file (for example with `mv -n`): a configured directory can hold native signing identities
  under the `.enc` name. Alternatively, remove `path` to keep using the default store.
  Listing now keeps a leading U+FEFF in secret IDs, and when the signing wrapping key cannot be read,
  secrets that authenticate under the store's own key remain usable.
  Custom WASM hosts that do not implement `canonicalizePath` now fail with `ENOTSUP` for an explicit
  `backends[].path`, and once `.keys.wrap` exists they write new entries in the implicit default store
  with the `.sec` suffix, which older releases cannot read.

- [#412](https://github.com/mike-north/vaultkeeper/pull/412) [`94e980c`](https://github.com/mike-north/vaultkeeper/commit/94e980cb17c1e4933a1c3ff985d88d64e3389633) Thanks [@mike-north](https://github.com/mike-north)! - Prevent deleting a current file-backed credential from exposing its retired legacy value.
  Preserve replacements stored while deleting legacy-only credentials, and apply the same legacy
  deletion semantics (for both `.enc` and `.sec` entries) to the WASM SDK and native Rust backend.
  The `<hex id>.del` suppression marker holds no ciphertext and never blocks creating the store's key.

  **Behaviour change:** the fallback to the pre-0.x `$HOME/.vaultkeeper/file` store now applies only
  when vaultkeeper uses the machine-default config directory (matched by identity, so a trailing
  slash or a symlink to it, or to a parent of a not-yet-created default, still counts; an empty
  `HOME` disables the fallback). With a custom config directory (`VAULTKEEPER_CONFIG_DIR`
  or `configDir`), secrets that exist only at the old location are no longer read, listed or
  deleted. Move them into `<configDir>/file`, or set the file backend's `path` to the old directory.

  If the old location cannot be probed or unlinked (for example `EACCES`), `delete` now still removes
  the current entry and records a suppression marker so the retired copy cannot resurface, then
  reports the legacy error. Released TypeScript versions before this one ignore `.del` markers, so
  when `delete` reports that the old-location copy could not be unlinked, remove it by hand. A
  current entry that is a link is still refused (`ELOOP`) and left untouched, but the old-location
  copy is suppressed and removed first; remove the link, then run delete again. While that fallback is active, `list` reports a failure to read the
  current file store (other than the directory not existing) instead of returning legacy IDs whose
  suppression markers it could not read.

  The native Rust file backend (used by the WASM SDK) now reserves its staging file exclusively, so
  concurrent writes cannot publish one another's ciphertext, and removes the staging file when a
  write fails.

  **Host changes:** the native CLI's fallback when `HOME` is unset now uses the account's home
  directory from the password database instead of `/tmp`.

  **WASM host:** `createNodeHost()` defines `legacyFileStoreDir` as a non-enumerable property, so a
  spread host with an overridden `configDir()` no longer inherits the legacy store.

- [#419](https://github.com/mike-north/vaultkeeper/pull/419) [`a154b98`](https://github.com/mike-north/vaultkeeper/commit/a154b98d1cfc6a214306420e0c808004be2e8dc1) Thanks [@mike-north](https://github.com/mike-north)! - Serialize trust-manifest updates across processes so independent approvals survive and conflicting first-use approvals require explicit reapproval.
  Resolve WASM manifest locks and wrapping-key publication through filesystem aliases, and create native approval directories with owner-only permissions.
  Use the same trust manifest and lock from TypeScript when the config path traverses a symlink.
  Merge batches of explicit trust approvals with the latest manifest so stale snapshots preserve existing hashes and trust tiers.
  Keep each trust update in the resolved directory protected by its lock, even if the config symlink is retargeted. Custom WASM hosts return that directory with their lock release callback.
  The native CLI creates owner-only trust locks on Unix and recovers locks held by exited Windows processes even when their process handles are still open.

  **Behaviour changes for custom hosts and mixed versions:**
  - A custom Rust `HostPlatform`, or a custom `WasmHostPlatform` without `lockTrustManifest`, now fails first-use trust approval with `LockingNotSupported` instead of writing the manifest without a lock.
  - `save_manifest` (Rust) now merges approvals into the latest manifest rather than replacing it, so it can no longer remove trusted hashes or change an existing trust tier.
  - Older SDKs and CLIs that share the same config directory still write the manifest without the lock.

- [#409](https://github.com/mike-north/vaultkeeper/pull/409) [`3e1f3f5`](https://github.com/mike-north/vaultkeeper/commit/3e1f3f53293eb6aaa6cb5b15ce28cb4670a604a8) Thanks [@mike-north](https://github.com/mike-north)! - Stop an already-open vault from restoring a revoked token key (#382). Rotating or revoking the token key now applies the change to the key state on disk, under the cross-process `keys.enc.lock` lock shared by the native CLI, the TypeScript library and the WASM SDK, instead of writing back the instance's in-memory copy. A vault opened before another process revoked or rotated the key can no longer bring the revoked key back or overwrite newer lease revocations, and it now sees another process's rotation and fails with `RotationInProgressError` while that rotation's grace period is active. The TypeScript library now keeps the native CLI's lease-revocation data (`session revoke`) when it rotates or revokes, including 64-bit values exactly; before, a TypeScript rotation dropped it. Each rotation or revocation also advances the revocation generation (`revStateGen`), so a lease check that saw the update rejects a restored older copy of `keys.enc`.

  The lock now behaves the same in every runtime: writers wait up to 10 seconds with jittered back-off (the WASM SDK now really pauses between attempts instead of retrying at once). A lock is taken over automatically, with no manual cleanup, when its timestamp is more than 30 seconds old or more than 30 seconds in the future (a clock stepped back), or when it is empty or unreadable — left by a process killed between creating the lock and writing it, or by power loss — and the file itself was last modified more than 30 seconds ago. Where the filesystem supports hard links, the lock is now written to a temporary file and linked into place, so it never exists empty. Just before saving, a writer checks that it still holds the lock and that `keys.enc` has not changed since it read it; if either check fails it writes nothing and fails with a `FilesystemError` (`permission: 'lock'`). A writer only removes the lock if it still holds it. The timeout message no longer suggests deleting the lock by hand. If removing the lock fails after a successful update, the call now reports an error that says the update was saved, instead of ignoring the failure, and the vault already uses the saved keys.

  **Limits:** a vault that is already open keeps accepting tokens sealed with a key that another process has since revoked, until it rotates or revokes a key itself or is reopened; key changes only reach other processes through `keys.enc`. Key changes made through the TypeScript library or the WASM SDK do not take the native CLI's `.token-admission.lock`, so they are not ordered against native token admissions the way native key changes are.

  **Breaking for custom hosts:** a custom Rust `HostPlatform` that does not implement `try_create_lock_file`, or a custom WASM host object without the new optional `tryCreateLockFile(path, content)` method, can still open a vault and read key state, but `rotateKey`/`revokeKey` (`rotate_key`/`revoke_key`) and lease revocations now fail with `LockingNotSupported` (`LockingNotSupportedError`) instead of writing without a lock. `tryCreateLockFile` must create the file exclusively (for example by hard-linking a temporary file into place, or Node's `open(path, 'wx', 0o600)`) and reject with `code: 'EEXIST'` when it already exists. Hosts can also add the optional `fileModifiedMs(path)` (Rust: `HostPlatform::file_modified_ms`), which returns the file's modification time in epoch milliseconds; without it an empty or unreadable lock is never taken over automatically. The native CLI host and `createNodeHost()` implement both.

  **Behaviour change:** the Rust `keys::save_key_state` only creates key state. When `keys.enc` already exists it now fails with a `Filesystem` error (`code: EEXIST`) instead of replacing the store from the snapshot; update an existing store with `VaultKeeper::rotate_key` or `revoke_key`.

- [#410](https://github.com/mike-north/vaultkeeper/pull/410) [`0cf407f`](https://github.com/mike-north/vaultkeeper/commit/0cf407f846d18341de5e225ee540b2a0e163d9d1) Thanks [@mike-north](https://github.com/mike-north)! - On Unix, the Node/WASM SDK and the native CLI now create new persistent key files with owner-only (`0600`) mode bits, verified before any key bytes are written. ACL handling differs by operation, as described below. Both hosts' `write_file` (used for the file backend's `file/.key`, and also for config, profiles, the trust manifest, YubiKey metadata and secret entries) now writes a fresh staging file, flushes it to disk, and atomically renames it over the destination. A failed or interrupted write preserves the previous file, and readers holding an older permissive file descriptor can only see its original bytes.

  On macOS, files published by `write_file`, including `file/.key`, are created without inheriting ACL grants from the storage directory. The wrapping key (`.keys.wrap`) and signing keys are published without replacing an existing file. They get the same verified `0600` mode, but their ACLs are not cleared, so on macOS they can still inherit an ACL entry from the storage directory.

  **Behaviour changes (native CLI and Node/WASM SDK):**
  - Because `write_file` now replaces the destination by rename, an existing file owned by another user is replaced by one owned by the writing user.
  - A symlinked destination (for example a dotfile-managed `config.json`) is still written through: the file at the link's target is replaced and the link is kept. As with Linux's `fs.protected_symlinks`, a link inside a sticky, world-writable directory such as `/tmp` is refused with `FilesystemError` naming the link unless it is owned by the writing user, by root, or by the directory's owner. As on Linux, a chain of up to 40 links resolves.
  - Replacing by rename breaks hard links: other names for the old file keep the old contents.
  - A destination that is a single-file bind mount (for example a `config.json` mounted into a Docker container) can no longer be written; the rename fails with `EBUSY`. Mount its directory instead.
  - On macOS, every `write_file` (not only key writes) runs `/bin/chmod -N` to clear inherited ACLs from its private staging directory. Under Node's `--permission` model, the SDK therefore needs `--allow-child-process` on macOS, or all of these writes fail with `FilesystemError`.

  With Node's permission model enabled, the SDK applies the required mode through the vault's filesystem write grant when Node disables descriptor-based `chmod`. Node's permission model also disables `fsync`, so under `--permission` staged files are renamed into place without being flushed first. Both hosts do the same on filesystems that reject `fsync` (`EINVAL`, `ENOSYS`, `ENOTSUP`).

- [#411](https://github.com/mike-north/vaultkeeper/pull/411) [`6e93461`](https://github.com/mike-north/vaultkeeper/commit/6e93461947d1ed0033b172ee59efcf5a1c8d5c87) Thanks [@mike-north](https://github.com/mike-north)! - Keep the first published wrapping key, file-store master key, and token state when multiple vaults initialize concurrently. Diagnose missing key material on read without generating a replacement.

  Preserve owner access under restrictive umasks in the native and WASM hosts, and accept cross-realm byte arrays in the WASM host bridge.

  **Breaking for custom hosts:** a custom Rust `HostPlatform` or WASM host object that implements neither `write_file_if_absent` / `writeFileIfAbsent` nor `publish_file_if_absent` / `publishFileIfAbsent` now fails on first use, including the first file-store write, with `LockingNotSupported` (`LockingNotSupportedError` in the WASM SDK), because the first key can no longer be published without a create-if-absent primitive: the earlier last-writer-wins fallback, which let concurrent first writers seal records under different keys, has been removed. The built-in native CLI host and `createNodeHost()` implement both and are unaffected. A WASM host whose `fileExists` resolves to anything other than a boolean is now an error rather than being treated as "absent".

  **Behaviour change:** a `keys.enc` that exists but cannot be authenticated or parsed with `.keys.wrap` now fails closed with a `DecryptionError` instead of being silently regenerated, which would have discarded its revocation state. The error names the file and how to recover: restore `keys.enc` and `.keys.wrap` from a backup, or delete `keys.enc` to start a fresh key state (every token issued so far then stops working).

  On filesystems without hard links, publication falls back to a rename guarded by a `.vkl` lock directory in the vault. A writer that publishes by hard link confirms afterwards that the destination is still its own file (same inode), so it does not report its link as the winner when a rename-fallback writer from another process or runtime has replaced it, even one that has already released the lock; a writer whose link finds the file already present waits for any such pending rename before adopting it. In the TypeScript library and the WASM SDK's Node host, a writer that reads an existing key before sealing a record under it, and a process that loads existing token state (`keys.enc`), also waits for a pending rename and re-reads, so it never issues tokens under state that is about to be replaced; reads of secret entries never wait on `.vkl`. The WASM Node host cannot tell a read for a write from any other read, so in the WASM SDK every read of a key or token-state file (`.key`, `.k.r`, `.keys.wrap`, `.keys.wrap.r`, `keys.enc`), including the one behind retrieving a secret, waits while `.vkl` is held. The `.vkl` check follows the vault path as the kernel resolves it, so a path spelled through a symlink and `..` finds the same lock. The native CLI does not yet do this: its read of an existing key does not wait, so in a narrow race it can seal a record under a key that a pending rename then replaces. Native renamers on Linux and macOS refuse to replace an existing file, so this can only happen when the renamer is the TypeScript library, or the native CLI on another platform or on a filesystem without a no-replace rename. If such a writer finds `.vkl` held and the lock stays held past the 10-second wait (for example, an abandoned lock from a crashed process on another boot), it fails with a lock error naming `.vkl` even though its own file may already be in place. To recover, make sure no vaultkeeper process is using the directory, delete the `.vkl` directory, and retry; the retry uses whichever file is in place.

- [#431](https://github.com/mike-north/vaultkeeper/pull/431) [`c5257af`](https://github.com/mike-north/vaultkeeper/commit/c5257af350baf7d40abe9155c5d8e298c6ee9202) Thanks [@mike-north](https://github.com/mike-north)! - **Behaviour change:** `vaultkeeper store` (both the npm CLI and the native CLI) now stores stdin exactly as given, except that one final line ending (`\n` or `\r\n`) is removed. Use the new `--raw` flag to keep that final line ending too. Input that is empty or whitespace-only is rejected without overwriting an existing value, and the npm CLI rejects stdin that is not valid UTF-8.

  Earlier versions trimmed all trailing whitespace (leading whitespace was already kept). The same input can therefore now store a different value. Check scripts that re-provision secrets after upgrading, in particular when:
  - the input has trailing spaces or tabs;
  - a file ends in a blank line (`store < token.txt` with `tok\n\n` now stores `tok\n`);
  - on Windows `cmd.exe`, `echo tok | vaultkeeper store` keeps the space before the pipe (`tok `). Use `echo tok| vaultkeeper store` instead.

  **Secret Service (Linux):** retrieving a credential no longer drops a final newline from the stored value. Items whose stored value ends in `\n` (for example written through the library with `vault.store(id, "x\n")`, or by hand with `echo x | secret-tool store …`) are now returned with that newline. Items stored through either CLI before this release were trimmed when stored and are unaffected.

- [#430](https://github.com/mike-north/vaultkeeper/pull/430) [`9319867`](https://github.com/mike-north/vaultkeeper/commit/93198677309b36f4417ead2ae1183d7ba8b75ae4) Thanks [@mike-north](https://github.com/mike-north)! - Derive the YubiKey inventory from the record files, so it stays consistent after concurrent stores or a failed `metadata.json` update. The index is still rewritten as a best-effort hint for older readers, but it is never read for membership. A record is recognized by its envelope version marker, so a truncated `2:` or `3:` record is still listed and can be deleted. Retired `1:` records are listed so cleanup can find them, but reads still refuse them.

  IDs whose UTF-8 filename could have several JavaScript spellings (they contain U+FFFD, or in TypeScript an unpaired surrogate) are now stored in a version `3` envelope that authenticates the exact UTF-16LE ID. The file is named `<hex>.vk3`, or `id-<SHA-384 hex>.enc` for long IDs. Older readers must upgrade to read version `3` records. Rust reports a TypeScript-only unpaired-surrogate record instead of dropping it. Upgrade every writer together for IDs that contain U+FFFD or unpaired surrogates. If an older client rewrites the legacy record after a newer one has upgraded the ID, reads and stores of that ID refuse with a `DecryptionError` naming the ambiguous generations, because neither copy is known to be current. Deleting the ID removes both copies.

  When a record cannot be read or identified, `list()` finishes the scan and then throws the new `InventoryIncompleteError` (code `inventory-incomplete`). The error carries the identified `ids` and the unreadable `paths`. Record-named files that cannot be attributed are reported this way too: a file shorter than a version marker, a hashed file whose ID belongs at a compact name, and a compact-shaped name that is not the canonical spelling of its ID. Delete can remove a legacy record whose spelling is ambiguous.

  Records and the `metadata.json` hint are staged in owner-only (`0600`) files, flushed, and published by atomic rename. Volumes that do not support flushing still publish atomically: Windows `ERROR_INVALID_FUNCTION` and `ERROR_NOT_SUPPORTED` in the native CLI, and the `EISDIR` that libuv reports for `ERROR_INVALID_FUNCTION` in Node, are tolerated alongside the existing unix codes.

  `@vaultkeeper/wasm`: custom hosts gain an optional `listDirForLowercaseLookup(path, include)`. YubiKey inventory requires it, and a host without it fails closed with a `FilesystemError` of code `ENOTSUP`. The Node host implements it. The native CLI's directory listing now reports per-entry errors instead of skipping them.

### Patch Changes

- [#414](https://github.com/mike-north/vaultkeeper/pull/414) [`35970d4`](https://github.com/mike-north/vaultkeeper/commit/35970d409d8261528ee5dbed4f9b3a94551f4744) Thanks [@mike-north](https://github.com/mike-north)! - Preserve the prior macOS Keychain credential when a replacement is rejected. Replace credentials only in their owning keychain and confirm absence across the search list before creating an item. Credentials are sent over stdin, never in command-line arguments.

  **Behaviour changes:**
  - Creating a new Keychain item now goes through one `security -i` command line, so a new value is limited to about 3 KB (4094 bytes after base64 encoding and the command itself). Larger new values fail with an `ExecError` before anything is written. Replacing an existing item has no such limit. The TypeScript backend previously accepted larger new values; the Rust backend previously split them silently.
  - New items require an ID without line breaks or NUL. In the TypeScript backend, existing IDs with line breaks, or longer than the input limit, can still be rotated. The Rust backend (`@vaultkeeper/wasm` and the native CLI) rejects such IDs for every store, including replacements.
  - Creating a secret now fails, instead of succeeding, when any keychain in the search list cannot be read.

- [#411](https://github.com/mike-north/vaultkeeper/pull/411) [`6e93461`](https://github.com/mike-north/vaultkeeper/commit/6e93461947d1ed0033b172ee59efcf5a1c8d5c87) Thanks [@mike-north](https://github.com/mike-north)! - Preserve single-winner initialization of persistent keys and token state on filesystems without hard links. Continue to publish signing identities atomically and report missing or malformed key material when opening existing sealed state.

  The TypeScript library, native CLI and WASM SDK no longer replace a malformed file-store master key (`file/.key`) or wrapping key (`.keys.wrap`), and no longer create a fresh one in place of a missing key, while sealed records depend on it (`*.enc` and `*.sec` secrets and `signing-keys/*.enc` in the file store's directory, which is `file/` or the configured `backends[].path`; `keys.enc`; or `signing/*.enc` and `signing/*.sig`). Storing a secret, enrolling a signing key, or writing first token state then fails with a `DecryptionError` naming the key file, instead of making those records permanently undecryptable. Restore the original key file from a backup. A record directory that cannot be listed counts as holding records, so it also blocks repair; the WASM host's `listDir` now reports only a missing directory as empty and surfaces other failures as filesystem errors. A malformed or missing key with nothing sealed under it is still repaired or created. A directory entry that is not an encrypted envelope at all is not counted (in the TypeScript library, an entry still counts if its decryptor would accept it, such as one with a trailing newline or unpadded base64), and neither is an entry proven to be sealed under the other key: a file-store `.enc` secret that authenticates under its own `.key` (read only if that `.key` is not a link elsewhere) when the file store shares `signing/`, or a file-store `.enc` entry that authenticates as a native signing identity under the seal key derived from `.keys.wrap` or a pending `.keys.wrap.r`. Failing to authenticate under the missing or malformed key being opened is not such proof, so any other `.enc` entry, including one in the live signing directory or one present while a stale `.keys.wrap.r` exists, still blocks creating or repairing the key; a `signing/*.sig` entry is never excluded.

- [#411](https://github.com/mike-north/vaultkeeper/pull/411) [`6e93461`](https://github.com/mike-north/vaultkeeper/commit/6e93461947d1ed0033b172ee59efcf5a1c8d5c87) Thanks [@mike-north](https://github.com/mike-north)! - Initialize owner-only persistent keys under Node's permission model, including with a restrictive umask and long vault paths that fit the publication lock. Keep application preloads out of the filesystem helper when a lock path requires relative I/O.

- [#411](https://github.com/mike-north/vaultkeeper/pull/411) [`6e93461`](https://github.com/mike-north/vaultkeeper/commit/6e93461947d1ed0033b172ee59efcf5a1c8d5c87) Thanks [@mike-north](https://github.com/mike-north)! - Publish persistent keys by hard link without taking the `.vkl` publication lock, since a hard link is already an atomic create-if-absent. The lock now only serializes the rename fallback on filesystems without hard links. A linker that finds the lock held waits for it and then keeps its key only if the destination still holds it, so a writer that renamed over it in the meantime wins for both. The native CLI's rename fallback also refuses to replace an existing file on Linux (`renameat2`) and macOS (`renamex_np`).

  Recover that lock from a writer that has exited (including one not yet reaped) or whose PID Linux or macOS has reused, in the same boot: on Linux the same boot ID and PID namespace, on macOS the same machine and boot session (`kern.bootsessionuuid`). A lock recorded under another boot or PID namespace is never reclaimed automatically, even on a machine with the same machine ID, because cloned VMs and container images share one. Locks written by earlier versions on macOS, which recorded no boot session, are likewise never reclaimed automatically. On Windows the owner scope is the `MachineGuid` alone, so two cloned Windows VMs sharing one volume without hard links are not told apart: one can reclaim a lock the other still holds when no process with that PID runs locally.

  Waiting for the lock now uses a 10-second wall-clock budget with jittered backoff, like the revocation-state lock. A lock that stays held fails with a typed filesystem error (`permission: 'lock'`, code `EEXIST`) that names the `.vkl` path and the owner's PID and scope, and says the lock can be deleted when no vaultkeeper process is using that directory. Lock markers are read without following symlinks or blocking on a FIFO or other special file, and are capped at 256 bytes.

  Preserve first-time file storage at the macOS path limit and keep built-in WASM rename fallback writes within the bridge's key-byte lifetime.

- [#458](https://github.com/mike-north/vaultkeeper/pull/458) [`766b596`](https://github.com/mike-north/vaultkeeper/commit/766b596e383d47b35325c21115e68b951fe1462b) Thanks [@mike-north](https://github.com/mike-north)! - Native CLI (`vaultkeeper-core` hosts that implement file locking): writers waiting for the revocation-state lock now back off with jitter and give up after 10 seconds of waiting, not after a fixed number of attempts. Many concurrent `session revoke` or key-rotation calls on a slow or busy machine no longer fail with a lock timeout while the holder is still making progress. The timeout message now reports how long the writer waited.

- [#411](https://github.com/mike-north/vaultkeeper/pull/411) [`6e93461`](https://github.com/mike-north/vaultkeeper/commit/6e93461947d1ed0033b172ee59efcf5a1c8d5c87) Thanks [@mike-north](https://github.com/mike-north)! - Preserve owner access under restrictive umasks and fail closed on dangling persistent-state symlinks. Clarify the WASM host publisher's borrowed buffer lifetime.

  Directories that the TypeScript library and the WASM SDK's Node host create for a vault (the config directory, `file/`, and `file/signing-keys/`) get owner access back after a restrictive umask such as `0o400` removes it. Before, the first store into a new `file/` directory failed with `EACCES` because the sealed-record check could not list it. Directories that already exist keep their permissions, so an existing directory that cannot be listed still blocks key creation. On macOS, the native CLI and the WASM SDK's Node host now stage new file-store master keys and wrapping keys in an ACL-free private directory, as they already did for replaced files, so a key published into a directory that grants inherited read ACLs does not inherit them. When a re-read of a missing key fails with a filesystem or lock error after sealed records are found, the native CLI and the WASM SDK now report that error, not a missing-key refusal that advises deleting records. The native CLI and WASM SDK now list a file-store secret-only (`.sec`) entry that exists but cannot be read, as the TypeScript library does, instead of silently omitting it; only a dangling link or a vanished entry is omitted.

- [#402](https://github.com/mike-north/vaultkeeper/pull/402) [`53d9bee`](https://github.com/mike-north/vaultkeeper/commit/53d9beebd15c79e9dc384f5458b8fe4d5a5f7271) Thanks [@mike-north](https://github.com/mike-north)! - Enforce finite-use token budgets across restarted and concurrent native CLI invocations. Order usage commits against native key rotation and revocation, and refuse queued launches without spending a use if their token's key was revoked while waiting.

  Clear transient plaintext key-state buffers after loading persisted keys.

  Finite-use tokens are now refused by the native CLI when the config directory is not owned by the current user or is writable by group or others (for example `0775` under umask `002`). Run `chmod 700` on the config directory to fix this. Tokens without a use limit are unaffected. The budget is enforced by the native CLI only; the TypeScript CLI and the WASM SDK still count uses per process.

## 0.5.0

### Minor Changes

- [#456](https://github.com/mike-north/vaultkeeper/pull/456) [`bc6fafa`](https://github.com/mike-north/vaultkeeper/commit/bc6fafa03f8512c16bfbbfab9ec5a9258f325048) Thanks [@mike-north](https://github.com/mike-north)! - **Breaking:** signing is now post-quantum only. Signing keys and signatures use ML-DSA-87 (FIPS 204, the CNSA 2.0 signature parameter set). Ed25519 has been removed with no compatibility path.
  - `SigningAlgorithm` is now `'ML-DSA-87'` (was `'EdDSA'`). The JWS `alg` header is `ML-DSA-87`. `verify()` returns `false` for any classical algorithm, including `EdDSA`.
  - The CLI's `key create --type` value is now `ml-dsa-87` (was `ed25519`).
  - A signing key's `kid` is now base64url(SHA-384(SPKI DER)), 64 characters (was SHA-256).
  - Signing keys created by earlier versions are Ed25519. They are refused with `InvalidKeyMaterialError`. Delete them, create new keys, and redistribute the new public keys to verifiers.
  - All packages now require Node.js 24.7 or newer, which provides ML-DSA in `node:crypto` and WebCrypto.
  - The minimum supported TypeScript version for consumers is now 5.6.3 (was 5.0.4), the oldest version `@types/node` 24 supports.
  - `@vaultkeeper/test-helpers` now requires `vaultkeeper` >=0.9.0 (the first ML-DSA release), and `vaultkeeper` requires `jose` ^6.1.0, the first release with ML-DSA support.

- [#457](https://github.com/mike-north/vaultkeeper/pull/457) [`1680ef2`](https://github.com/mike-north/vaultkeeper/commit/1680ef2ccb5b97f5d658ac19afb8ad6c01466e0f) Thanks [@mike-north](https://github.com/mike-north)! - **Breaking:** every hash vaultkeeper computes is now SHA-384 (CNSA 2.0). SHA-256 has been removed with no compatibility path.
  - Executable identity is a 96-character SHA-384 hex digest: `hashExecutable`, `ExecutableTrustStatus.hash`, the trust (TOFU) manifest and the token `exe` claim. Hashes in an existing trust manifest no longer match, so approve your executables again: `vaultkeeper approve --script <path>` with the npm CLI, or `vaultkeeper approve --path <path>` with the native CLI.
  - The YubiKey backend now derives its encryption key with HKDF-SHA-384 and writes format version `2`. A secret stored by an earlier version (format `1`) is refused with a `DecryptionError` that says to delete it and store it again.
  - The CLI's token cache file names now use SHA-384, so existing cached tokens are ignored and re-fetched.

### Patch Changes

- [#421](https://github.com/mike-north/vaultkeeper/pull/421) [`1634277`](https://github.com/mike-north/vaultkeeper/commit/1634277934d256e207a0a5fd086fc602bd1e1a12) Thanks [@mike-north](https://github.com/mike-north)! - Publish file-backed signing identities atomically without replacing an existing key. Concurrent first-time writers reuse the wrapping key selected by the filesystem, and a later writer can complete an interrupted wrapping-key repair using the selected key.

  Ordinary storage continues to work on filesystems without hard links. The TypeScript SDK can initialize and repair wrapping keys in macOS config directories up to the 1,009-byte limit supported by key-state persistence. TypeScript, native Rust, and WASM use the same repair filename for shared wrapping keys.

  The TypeScript file backend can also initialize and repair wrapping keys in ordinary secret storage directories up to 1,018 bytes on macOS when the secret filename fits.

- [#408](https://github.com/mike-north/vaultkeeper/pull/408) [`2410202`](https://github.com/mike-north/vaultkeeper/commit/241020293f478f13d59794b9982e466bd48f1c8e) Thanks [@mike-north](https://github.com/mike-north)! - Preserve finite-use authorization budgets through expiry under capacity pressure, including signing leases. New finite-use authorizations fail closed when all accounting slots are live.

  Scrub the decrypted secret value when authorization is refused, including when a retained finite-use budget is exhausted or the accounting table is full.

  JWE expiry continues to advance after backward wall-clock adjustments, and issued handles honor the same cutoff as redemption.

- [#429](https://github.com/mike-north/vaultkeeper/pull/429) [`f659e75`](https://github.com/mike-north/vaultkeeper/commit/f659e754bb20844e04aeb90ac4aec6d9566d2af5) Thanks [@mike-north](https://github.com/mike-north)! - Align JWE trust-tier claims across TypeScript and Rust. New tokens use string tiers; both runtimes accept legacy numeric tiers.

  Reject non-integer numeric tier spellings consistently and avoid recording executable trust when token creation fails.

- [#359](https://github.com/mike-north/vaultkeeper/pull/359) [`1bb8abb`](https://github.com/mike-north/vaultkeeper/commit/1bb8abb0f289d2037a5e23766e7e15e64984c9ad) Thanks [@mike-north](https://github.com/mike-north)! - Require verified executable identity at the requested trust tier when resolving elevated-trust profile secrets and leases.

### Also in this release

These changes shipped in 0.5.0 without changelog entries (added afterwards, #361):

- [#353](https://github.com/mike-north/vaultkeeper/pull/353) Add `LockingNotSupportedError`, raised when a host cannot create an exclusive lock file.

The Rust crates share this version. The 0.5.0 crates were not published to crates.io (the release stopped at an npm publish failure), so these Rust changes are not on crates.io until the 0.5.0 crates are published. The core changes (#330, #335) are also in this package's rebuilt `.wasm`:

- [#335](https://github.com/mike-north/vaultkeeper/pull/335) The native CLI gains the `run` verb with full stdio and signal pass-through.
- [#350](https://github.com/mike-north/vaultkeeper/pull/350) Native `exec` is folded into `run --token` / `--as` and deprecated.
- [#330](https://github.com/mike-north/vaultkeeper/pull/330) Session signing leases are redeemed through the core handle table.
- [#347](https://github.com/mike-north/vaultkeeper/pull/347) The public `HandleTable::insert_signing` path can no longer bypass the signing-handle gate.
- [#351](https://github.com/mike-north/vaultkeeper/pull/351) A presence-per-use `delete` on a touch-configured YubiKey is refused instead of succeeding without a touch.
- [#353](https://github.com/mike-north/vaultkeeper/pull/353) The native CLI locks the revocation state's read-modify-write, so concurrent revocations no longer lose updates.

## 0.4.0

### Minor Changes

- [#259](https://github.com/mike-north/vaultkeeper/pull/259) [`3163724`](https://github.com/mike-north/vaultkeeper/commit/31637244d94d7e4271045dd14cf56c7eb80327a3) Thanks [@mike-north](https://github.com/mike-north)! - Phase 0 bridge contracts for the consolidation effort (issue #239): the Rust `HostPlatform` trait and its WASM/JS bridge gain the primitives a host-implemented backend and delegated network access will need in later phases.

  `HostPlatform::exec` now accepts an `ExecOptions` bundle (`stdin`, `env`, `cwd`) instead of a bare `stdin` argument — `@vaultkeeper/wasm`'s `WasmHostPlatform.exec` mirrors this with an optional third `options` argument, and `createNodeHost()` implements `env` as `{ ...process.env, ...options.env }` and `cwd` via `child_process.execFile`'s own `cwd` option. Omitting `options` (or any of its fields) reproduces the exact pre-#239 behavior — no existing caller's behavior changes.

  A new `HostPlatform::http_fetch` primitive lands with its `@vaultkeeper/wasm` counterpart `WasmHostPlatform.httpFetch`, implemented in `createNodeHost()` over the global `fetch`. No core consumer calls it yet — the delegated-access port in a later issue is the first real caller — but the primitive is fully wired end-to-end and covered by direct tests today.

  A new optional `HostPlatform::prompt_approval` capability lets a host offer interactive human approval for a sensitive action; an absent implementation (the default on every existing host) fails closed (`false`) rather than auto-approving. `@vaultkeeper/wasm` exposes this as the optional `WasmHostPlatform.promptApproval` method.

  `@vaultkeeper/wasm` also publishes a new `HostSecretBackend` contract type — the shape a JS/TS-implemented secret backend must satisfy to be driven by the Rust core — backed by a new `JsSecretBackend` scaffold in `crates/vaultkeeper-wasm` that dispatches `store`/`retrieve`/`delete`/`exists`/`list` over JS callbacks (all-async, `Uint8Array` at the boundary, never `Buffer`). Registry dispatch and the capability/signing methods on the contract (`getCapabilities`, `generateSigningKey`, `getPublicKey`, `signWithKey`) are forward-looking — not yet wired to Rust — pending the capability trait (issue #242) and signing trait (issue #237).

- [#284](https://github.com/mike-north/vaultkeeper/pull/284) [`d88a17f`](https://github.com/mike-north/vaultkeeper/commit/d88a17f98508888ee9654994039705ea666bd9ea) Thanks [@mike-north](https://github.com/mike-north)! - Additive handle-based capability surface for the `authorize()` result (issue #241): `WasmAuthorization` gains a `handleId` getter exposing the underlying core capability handle id, and `WasmVaultKeeper` gains `resolveSecretClaims(handleId)` and `releaseHandle(handleId)`.

  `authorize()`'s existing public shape (`claims`, `response`, `secretAvailable`, `readSecret()`) is unchanged and continues to work exactly as before — internally it now mints a core-side `HandleTable` entry, performs the one-time `read_secret` against it immediately, and caches the result on the returned `WasmAuthorization`, so `claims` no longer carries the raw secret (`val`) across the WASM boundary at all; the secret was already redacted from the observable `claims` shape before this change, and still is.

  `resolveSecretClaims(handleId)` lets a caller re-fetch the same non-secret claims later from the retained handle (refusing a signing-key handle with `AuthorizationDenied`), and `releaseHandle(handleId)` lets a caller evict the handle explicitly once done with it rather than waiting on expiry or the table's FIFO size cap. These are the primitives a future handle-based engine swap builds on directly instead of the eager `authorize()` wrapper; no existing caller needs to change.

- [#286](https://github.com/mike-north/vaultkeeper/pull/286) [`653f4af`](https://github.com/mike-north/vaultkeeper/commit/653f4af3febb6fc86cc1a1c6537c2401895e9c6d) Thanks [@mike-north](https://github.com/mike-north)! - Introduce the environment profile primitive in `vaultkeeper-core` (issue #277): serde schema, a fail-closed loader, and `profile init/show/list/lint` in the Rust CLI. Profiles are named, declarative binding sets (env-var name → secret source → materialization mode → policy) stored at `$CONFIG_DIR/profiles/<name>.json`, never inside `config.json`.

  `@vaultkeeper/wasm` gains the `MaterializeModeUnsupportedError` typed error class (and its `materialize-mode-unsupported` error code), thrown when a profile's `materialize` field uses the reserved-but-not-yet-implemented object form (`{ "mode": "reference", ... }`).

- [#252](https://github.com/mike-north/vaultkeeper/pull/252) [`3cf4d25`](https://github.com/mike-north/vaultkeeper/commit/3cf4d25adc5d82befc1a1def21a631defbe0a993) Thanks [@mike-north](https://github.com/mike-north)! - Port encrypted key-state persistence (`keys.enc` + `.keys.wrap`) to the Rust core, closing the parity gap where the WASM SDK's `KeyManager` was memory-only. A JWE minted by one process (or `VaultKeeper` instance) is now authorized by a later one sharing the same config directory, and the rotation grace-period guard (`RotationInProgressError`) now survives a restart instead of resetting.

  The on-disk format is byte-for-byte compatible with the pure-TypeScript `vaultkeeper` library's existing `keys/storage.ts`: a store written by either implementation loads correctly in the other.

  Breaking (0.x): `rotateKey()` and `revokeKey()` are now async (`Promise<void>` instead of `void`), since persisting the new key state requires an I/O call. Versioned as a minor bump under 0.x semver (breaking changes ship as minor bumps while the SDK is pre-1.0).

  ```ts
  // Before — synchronous:
  vault.rotateKey()

  // After — await the persisted rotation:
  await vault.rotateKey()
  ```

  The `WasmHostPlatform` interface consumed by `createNodeHost()` also gains a `renameFile(from, to)` method, used for atomic write-then-rename persistence.

### Patch Changes

- [#251](https://github.com/mike-north/vaultkeeper/pull/251) [`5f1f370`](https://github.com/mike-north/vaultkeeper/commit/5f1f37000963fe24fab8b9d0264384897de2e4fb) Thanks [@mike-north](https://github.com/mike-north)! - Complete the `VaultError` taxonomy so it can bridge losslessly to `@vaultkeeper/wasm`. The Rust core gains 14 new `VaultError` variants (`NotCapable`, `PresenceDeclined`, `PresenceTimeout`, `InvalidKeyMaterial`, `SigningKeyNotFound`, `SigningKeyAlreadyExists`, `SigningNotSupported`, `Exec`, `Fetch`, `InvalidToken`, `AccessorConsumed`, `ConfigValidation`, `UnknownBackendType`, `ConfigParse`) with machine-readable context fields matching the pure-TypeScript `vaultkeeper` library's error classes.

  `@vaultkeeper/wasm` now exports the matching typed error classes — `NotCapableError`, `PresenceDeclinedError`, `PresenceTimeoutError`, `InvalidKeyMaterialError`, `SigningKeyNotFoundError`, `SigningKeyAlreadyExistsError`, `SigningNotSupportedError`, `ExecError`, `FetchError`, `ConfigValidationError`, `UnknownBackendTypeError`, `ConfigParseError` — plus `BackendLockedError`, `DeviceNotPresentError`, `AuthorizationDeniedError`, `BackendUnavailableError`, `PluginNotFoundError`, `InvalidAlgorithmError`, and `SetupError`, which had Rust-side variants already but were never reconstructed at the WASM boundary and previously collapsed to the generic `VaultError` base class.

  The error-code table that drives the boundary (`vaultErrorCode`) is now a single source of truth shared by the Rust match (`vault_error_code`/`vault_error_fields` in `vaultkeeper-core`) and the TypeScript reconstruction map (`ALL_VAULT_ERROR_CODES` in `@vaultkeeper/wasm`'s `errors.ts`), with a parity test asserting both sides list exactly the same codes and that every code round-trips to the correct typed subclass with the correct field values. No existing error path changed behavior.

- [#287](https://github.com/mike-north/vaultkeeper/pull/287) [`df3ed7b`](https://github.com/mike-north/vaultkeeper/commit/df3ed7bee48c576db0ba266b7a842eb67cd8b6c6) Thanks [@mike-north](https://github.com/mike-north)! - Internal: `validateClaims`/`validate_claims` — the single validation chokepoint every token passes through, in both the TypeScript library and the Rust core — now discriminate on a claims payload's kind. An ordinary secret claim still requires a non-empty `val` and `bkd` exactly as before; a session signing-key lease (no secret value) instead requires a non-empty `kid` and a present `kgen` (never defaulted to generation 0). No public API changed — `VaultClaims` remains an internal type, and every existing secret-token code path is unchanged.

- [#253](https://github.com/mike-north/vaultkeeper/pull/253) [`c230593`](https://github.com/mike-north/vaultkeeper/commit/c230593880f1385e0bedc7e5973761d91cfa7cfb) Thanks [@mike-north](https://github.com/mike-north)! - Rebuild the committed WASM binary with explicit `wasm-opt -Oz` optimization (previously relying on wasm-pack's implicit default). No runtime API changes — the artifact is smaller, not different in behavior.

- [#250](https://github.com/mike-north/vaultkeeper/pull/250) [`4fdbe31`](https://github.com/mike-north/vaultkeeper/commit/4fdbe31b3bba7e7ef738a6f7ae0b78783a8036ac) Thanks [@mike-north](https://github.com/mike-north)! - Fix the Rust core's zero-config default backend to be `file` on every platform, matching the `vaultkeeper` (TS) package's #98 fix.

  Previously, when no `config.json` existed, the Rust core (and therefore `@vaultkeeper/wasm`, which wraps it) fell back to a platform-native backend — `keychain` on macOS, `dpapi` on Windows — instead of the portable, self-contained AES-256-GCM encrypted `file` backend. This silently wrote secrets into the real OS keychain/credential store for any consumer that never wrote an explicit config, reintroducing the exact regression #98 fixed on the TypeScript side. Explicit configuration that selects `keychain`/`dpapi` is unaffected; only the zero-config fallback changed.

## 0.3.0

### Minor Changes

- [#121](https://github.com/mike-north/vaultkeeper/pull/121) [`7c8ab85`](https://github.com/mike-north/vaultkeeper/commit/7c8ab857859049fce5d9e1518d13a2b126293540) Thanks [@mike-north](https://github.com/mike-north)! - Scope `doctor` to the active/configured backend so a fresh install no longer looks broken. Previously `doctor` rendered every non-`'ok'` check with a failing `✗` icon, including plugin-backend tools (`ykman`, `op`) that weren't configured — on the post-#98 `file`-default install, this meant the very first `doctor` run showed a failing check for a YubiKey/1Password tool the user never opted into.

  `PreflightResult.checks` entries are now `ScopedPreflightCheck` (a `PreflightCheck` plus `required: boolean`), reflecting whether each dependency is required for the active/configured backend(s). The CLI only renders the `✗` icon for checks that are both required and failing; unmet optional checks still surface, without the failure icon, in the `Warnings` section. Opt-in backends still get their dependency checks promoted to required when configured (e.g. `--backend yubikey` requires `ykman`).

- [#161](https://github.com/mike-north/vaultkeeper/pull/161) [`b37bfd7`](https://github.com/mike-north/vaultkeeper/commit/b37bfd701cb094a4ea6106e4bbf8300c3883272b) Thanks [@mike-north](https://github.com/mike-north)! - Breaking (0.x): `@vaultkeeper/wasm`'s `setup()` now requires an explicit executable-trust choice, closing a security-parity gap with the TypeScript `vaultkeeper` library. Versioned as a minor bump under 0.x semver (breaking changes ship as minor bumps while the SDK is pre-1.0).

  Previously the WASM SDK's `setup()` defaulted the executable identity to the `'dev'` sentinel when `executablePath` was omitted, so a bare `vault.setup(name, value)` silently minted an unverified token — the same permissive default that `VaultKeeper.setup()` in the pure-TypeScript library retired. The two SDKs now share the same explicit-choice contract.

  Callers must now provide exactly one of:
  - `executablePath` — the calling executable's real path, bound into the minted token, or
  - `skipTrust: true` — a self-describing, greppable, development-only opt-out that deliberately skips the binding.

  Supplying neither — or both — or the retired `'dev'` sentinel as `executablePath` now throws the new typed `ExecutableTrustRequiredError` (a `VaultError` subclass, exported from the package root) instead of silently minting an unverified token. Its `reason` field is `'missing-choice'`, `'conflicting-choice'`, or `'legacy-dev-sentinel'`, matching the library's `ExecutableTrustRequiredError`.

  **Migration** — every existing `setup()` call must now name a trust choice:

  ```ts
  // Before — unverified by default (silent skip):
  vault.setup('MY_API_KEY', 'my-secret-value')

  // After — bind the calling executable (production):
  vault.setup('MY_API_KEY', 'my-secret-value', { executablePath: process.argv[1] })

  // After — deliberately skip the binding (development/tests only):
  vault.setup('MY_API_KEY', 'my-secret-value', { skipTrust: true })
  ```

  Callers that passed the `'dev'` sentinel as `executablePath` must switch to `skipTrust: true`; the legacy sentinel is now rejected at runtime with `ExecutableTrustRequiredError` (`reason: 'legacy-dev-sentinel'`).

- [#154](https://github.com/mike-north/vaultkeeper/pull/154) [`fc544ae`](https://github.com/mike-north/vaultkeeper/commit/fc544aeb949f5064c9525f356dbe03a35296be25) Thanks [@mike-north](https://github.com/mike-north)! - Fix the WASM SDK's JS host bridge erasing filesystem errno codes: a permission-denied read or delete previously surfaced as a generic `VaultError`, indistinguishable from any other failure, instead of a typed error a caller could branch on.

  `readFile`/`deleteFile`/`fileExists` in the Node host bridge (`createNodeHost`) now reject with a structured `{ message, path, code }` contract that `JsHostPlatform` (the Rust side of the bridge) reads back to build a typed `VaultError::Filesystem`, mirroring the native CLI host's classification: a genuine "does not exist" still resolves to `SecretNotFoundError`, while permission and other errno failures now surface as a new public `FilesystemError` (with `path`, `permission`, and `code` fields — `code` carries the underlying errno, e.g. `EACCES`, when available). Exported from `@vaultkeeper/wasm` alongside the rest of the typed error hierarchy.

- [#85](https://github.com/mike-north/vaultkeeper/pull/85) [`b8262d9`](https://github.com/mike-north/vaultkeeper/commit/b8262d95c8017f0a59f7c8ed9d48f339edb890f3) Thanks [@mike-north](https://github.com/mike-north)! - Stop `authorize()` from returning the raw secret and add typed errors.

  `authorize()` no longer exposes the plaintext secret on its result: the returned
  `claims` no longer carry `val`. The secret is now read through a one-time
  `SecretAccessor` on `result.secret` (`secret.read((value) => ...)`), mirroring the
  `createSecretAccessor` pattern in the TypeScript library — the value is available
  exactly once and is never part of the default return shape.

  The SDK now exports a typed error hierarchy aligned with `VaultError`
  (`SecretNotFoundError`, `InvalidTokenError`, `TokenExpiredError`, `KeyRotatedError`,
  `KeyRevokedError`, `TokenRevokedError`, `UsageLimitExceededError`,
  `RotationInProgressError`, `AccessorConsumedError`), and thrown errors are real
  instances of these classes so `err instanceof VaultError` holds across the ecosystem.

  This is a breaking change to the `authorize()` return shape: code that read
  `result.claims.val` must switch to `result.secret.read(...)`.

- [#178](https://github.com/mike-north/vaultkeeper/pull/178) [`09c48d7`](https://github.com/mike-north/vaultkeeper/commit/09c48d7cb6dddee2e96cf7c0f2061bf9a43503dc) Thanks [@mike-north](https://github.com/mike-north)! - Enforce executable-trust verification in `setup()` when an `executablePath` is supplied.

  Previously, passing `executablePath` bound the raw path into the token's `exe` claim with no hashing and no trust-manifest consultation — a caller that explicitly asked for executable trust got none. `setup()` now hashes the executable and runs trust-on-first-use verification (Sigstore → trust-manifest match → TOFU first-encounter) through the host bridge, binding the verified hash into the `exe` claim, matching the pure-TypeScript `vaultkeeper` library's behavior.
  - A first encounter records the executable's hash under trust-on-first-use. A later `setup()` with a matching hash passes; a changed hash throws the new `IdentityMismatchError` (carrying `previousHash` / `currentHash`) rather than silently re-approving.
  - The first-encounter manifest write is committed only after the token has been minted, so a failed `setup()` never leaves a premature trust record behind.
  - `skipTrust: true` is unchanged — it still opts out of verification and mints a `'dev'`-bound token.

  **Behavior change:** `setup()` is now `async` and returns `Promise<string>` (it performs executable hashing and manifest I/O). Callers must `await` it. Supplying `executablePath` now performs real verification and can throw `IdentityMismatchError`.

- [#203](https://github.com/mike-north/vaultkeeper/pull/203) [`9b3e193`](https://github.com/mike-north/vaultkeeper/commit/9b3e193eed2125d28f381df40ce0be5317e604cc) Thanks [@mike-north](https://github.com/mike-north)! - Enforce the `setup()` executable-trust choice at compile time in `@vaultkeeper/wasm`, matching the TypeScript `vaultkeeper` library. Versioned as a minor bump under 0.x semver (a tightened type contract is a compile break for callers omitting the choice, but ships as a minor while the SDK is pre-1.0).

  Previously `setup()`'s options argument was typed as optional (`options?: SetupOptions`) with all-optional fields, so a two-argument `vault.setup(name, value)` — or `vault.setup(name, value, {})` — type-checked cleanly yet threw `ExecutableTrustRequiredError` (`reason: 'missing-choice'`) at runtime. WASM users got no compile-time protection on the very trust choice the rest of the ecosystem type-enforces.

  `SetupOptions` is now `SetupOptionsBase` (`ttlMinutes` / `useLimit` / `backendType`) intersected with a discriminated union requiring **exactly one** of `executablePath` or `skipTrust: true`, and the options argument is required. As a result these are now compile errors instead of runtime-only failures:

  ```ts
  vault.setup('MY_API_KEY', 'my-secret-value') // missing choice
  vault.setup('MY_API_KEY', 'my-secret-value', {}) // missing choice
  vault.setup('MY_API_KEY', 'my-secret-value', { executablePath: p, skipTrust: true }) // both
  ```

  The valid single-choice forms are unchanged:

  ```ts
  vault.setup('MY_API_KEY', 'my-secret-value', { executablePath: process.argv[1] })
  vault.setup('MY_API_KEY', 'my-secret-value', { skipTrust: true })
  ```

  The runtime `ExecutableTrustRequiredError` remains as a backstop for untyped (plain-JavaScript) callers.

### Patch Changes

- [#205](https://github.com/mike-north/vaultkeeper/pull/205) [`2086c0a`](https://github.com/mike-north/vaultkeeper/commit/2086c0ab38a7aafd0059c95f2e4a21b7bd32d29c) Thanks [@mike-north](https://github.com/mike-north)! - Fix the WASM SDK failing to read a config directory produced by the documented `vaultkeeper config init` flow. `config init` (and the README example) writes `defaults.trustTier` as a bare JSON number (`3`), but the Rust-core config reader behind the SDK required a string-encoded number, so `createVaultKeeper()` threw `VaultError: Failed to parse config` on a CLI-produced config.

  The core config reader now accepts `trustTier` as either a bare number (`3`) or a string-encoded number (`"3"`), and writes the bare-number form — aligning the native CLI output, the TS CLI, the TS library, and the README on one canonical wire form while remaining backward compatible with existing string-form configs. The `tid` claim in JWE tokens is unchanged and keeps its string wire form.

- [#187](https://github.com/mike-north/vaultkeeper/pull/187) [`a822564`](https://github.com/mike-north/vaultkeeper/commit/a8225649de1d9ab062055ef3eab96374cc31e2f9) Thanks [@mike-north](https://github.com/mike-north)! - Ship a per-package `LICENSE` and align docs for signing/verification and packaging.
  - Every published package now carries its own `LICENSE` file and lists `LICENSE` + `README.md` explicitly in its `files` array, so the packaging declaration matches what npm actually ships (previously only a root `LICENSE` existed, which `npm pack` does not include in per-package tarballs). A packaging test now asserts `LICENSE` is present in each tarball.
  - Documented `sign()`'s precondition that the stored secret must be **PEM private-key** material — secrets are stored as strings and `crypto.createPrivateKey()` treats a string as PEM, so raw binary DER must be converted to PEM before storing; a plain-string secret throws `InvalidKeyMaterialError`. Added a distinct example key and a runnable end-to-end `generateKeyPairSync` → store → sign → verify walkthrough, plus `InvalidKeyMaterialError` in the repository README's error table.
  - Scoped the delegated access patterns (`fetch()`/`exec()`/`getSecret()`/`sign()`/`verify()`) explicitly to the TypeScript library and clarified that `@vaultkeeper/wasm`'s `executablePath` is a non-enforcing claim label, unlike this library's TOFU-verified `executablePath`.
  - Added a `getSecret()` code sample, a top-of-README quick-links/TL;DR block, a note that doctor deliberately checks all supported backends' tooling, and a more precise TypeScript-version note that shows the exact known-good consumer `compilerOptions` the CI matrix verifies across TypeScript 5.0.4–7.0.2.

- [#77](https://github.com/mike-north/vaultkeeper/pull/77) [`26c876c`](https://github.com/mike-north/vaultkeeper/commit/26c876c4ba58eff1639cf6e2307f8c01fe5d85bd) Thanks [@mike-north](https://github.com/mike-north)! - Ship a package-specific README.md and `repository`/`homepage`/`bugs` metadata with every published package, so registry consumers get install instructions and a quick start without leaving npm.

- [#112](https://github.com/mike-north/vaultkeeper/pull/112) [`5a8c11d`](https://github.com/mike-north/vaultkeeper/commit/5a8c11dd51ea844eb708de60aed2422fe94de269) Thanks [@mike-north](https://github.com/mike-north)! - Fix a doc comment on `SecretAccessor` that referenced the non-existent `createSecretAccessor` export instead of the real `getSecret()` pattern it mirrors. No behavior change.

- [#135](https://github.com/mike-north/vaultkeeper/pull/135) [`c1a4c0a`](https://github.com/mike-north/vaultkeeper/commit/c1a4c0ac929bc2096d3dfd7d30b7a977f9ddf703) Thanks [@mike-north](https://github.com/mike-north)! - Fix the Rust core's file backend collapsing distinct failure modes into wrong or unstructured errors:
  - `retrieve()` no longer misreports a read failure on an entry that actually exists (e.g. a permission error) as `SecretNotFoundError`. Only a genuine "entry does not exist" maps to `SecretNotFoundError`; other read failures now propagate with their real message instead of the misleading "secret not found".
  - `delete()` no longer collapses a non-not-found delete failure into an opaquely re-wrapped message.
  - Corrupted ciphertext or a failed AES-GCM auth tag on `retrieve()` now throws a new typed `DecryptionError` (with a `path` field), mirroring the `vaultkeeper` library's `DecryptionError`, instead of the untyped catch-all error.

- [#213](https://github.com/mike-north/vaultkeeper/pull/213) [`2e01b05`](https://github.com/mike-north/vaultkeeper/commit/2e01b05c50514f6897bfb5362b5f3901f81e4f48) Thanks [@mike-north](https://github.com/mike-north)! - Fix two trust-manifest integrity gaps in the Rust core's TOFU verify/commit split. `PendingTrust::commit` now reloads the on-disk manifest immediately before saving and re-classifies the staged `(namespace, hash)` entry against the current state: a concurrent write to a **different namespace** is preserved (previously it was silently discarded by saving the verify-time snapshot — mirrors the TypeScript SDK's fix for the same hazard), and a concurrent write of a **different hash for the same namespace** is now refused as a TOFU conflict (`IdentityMismatchError`, nothing written) instead of being silently merged in as a second approved hash.

- [#220](https://github.com/mike-north/vaultkeeper/pull/220) [`e800683`](https://github.com/mike-north/vaultkeeper/commit/e80068344a5ab0483b1cd98e55619c8b8f51b363) Thanks [@mike-north](https://github.com/mike-north)! - Polish setup() editor guidance and CLI/README papercuts.

  **`setup()` compile-error hint.** Both `VaultKeeper.setup()` in the `vaultkeeper` library and `@vaultkeeper/wasm` now carry a TSDoc note that names the exact compile errors a missing trust choice produces (TS2554/TS2345) and the two remedies — add exactly one of `executablePath` or `skipTrust: true` — so hovering the call in-editor explains the fix rather than leaving the bare compiler message. The WASM `setup()` also gains a runnable `@example`.

  **`useLimit` "use" semantics documented.** The README now spells out that `useLimit` bounds calls to `vault.authorize(jwe)`, not downstream delegated `fetch()`/`exec()`/`getSecret()` calls: each `authorize(jwe)` consumes one use, and the resulting `CapabilityToken` can be reused across many delegated calls; only a second `authorize(jwe)` throws `UsageLimitExceededError`.

  **`verify` inline-PEM parsing.** `vaultkeeper verify --public-key`/`--signature` now reject inline PEM material with a clear, actionable usage error (exit 2) instead of node's opaque "argument is ambiguous" — the flags are file-path-only, and the message says so and points at the `--public-key=<path>` escape for a path that legitimately begins with a dash.

  **Unknown-command suggestion.** An unrecognized subcommand now prints an npm/git/cargo-style `Did you mean '<closest>'?` suggestion (e.g. `doctro` → `doctor`) plus a one-line pointer to `vaultkeeper --help` and the docs, giving tarball-only users a discovery path.

  **README Quick Start.** The CLI Quick Start code block now includes an inline `--config-dir`/`VAULTKEEPER_CONFIG_DIR` reminder so a copy-paster gets the isolated-config guidance that was previously only in prose.

- [#196](https://github.com/mike-north/vaultkeeper/pull/196) [`7ee1a61`](https://github.com/mike-north/vaultkeeper/commit/7ee1a61b15a044db2444970adc2c3d7013f5fa47) Thanks [@mike-north](https://github.com/mike-north)! - Type-enforce the `setup()` trust choice, fix the quick-start rebuild footgun, and polish docs and CLI usage errors.

  **`SetupOptions` is now a discriminated union (type-enforced trust XOR).** `VaultKeeper.setup()`'s options argument is required and must carry **exactly one** of `executablePath` (TOFU verification) or `skipTrust: true` (development opt-out). Supplying neither — including a bare `setup('NAME')` or `setup('NAME', {})` — or both is now a **compile-time** error rather than a runtime-only failure; `ExecutableTrustRequiredError` remains the runtime backstop for untyped (plain-JavaScript) callers. `SetupOptionsBase` is exported for the common (non-trust) options. `@vaultkeeper/test-helpers` gains a matching public `TestVaultSetupOptions` type; `TestVault.setup()` keeps its permissive, trust-choice-optional signature (it still defaults to `skipTrust: true`).

  **Quick-start rebuild footgun fixed.** The library quick start no longer steers first-timers to `executablePath: process.argv[1]`, which pins TOFU trust to the compiled entry-file hash and throws `IdentityMismatchError` on the next run after any rebuild. The runnable snippets now use the development-safe `{ skipTrust: true }`, with an inline warning and a clearly-framed production example that binds a **stable** anchor (a released binary or `process.execPath`), plus a cross-reference to Development mode for frequently-rebuilt local callers.

  **Docs and CLI papercuts.** Documented `exec()`'s `[REDACTED]`-by-default output redaction and the `redact: false` opt-out in the library README; clarified that `VaultKeeper.init()` is in-memory and does not write `config.json` (only the CLI `config init` does); clarified that pre-approving a caller is a required first step for non-interactive/CI first `exec` (CLI) versus auto-recorded on first encounter (library); and documented the WASM `doctor()` unscoped required-vs-informational semantics. The CLI now prints a `Usage:` block (and exits 2) for an unknown top-level flag, matching the unknown-command and subcommand-level usage errors.

- [#176](https://github.com/mike-north/vaultkeeper/pull/176) [`f2baa86`](https://github.com/mike-north/vaultkeeper/commit/f2baa86b9f329a5a557f27c5985a3950c351e7b5) Thanks [@mike-north](https://github.com/mike-north)! - Close the `@vaultkeeper/wasm` getting-started and API-reference documentation gaps.
  - The WASM quick start now leads with an ESM-setup callout. `@vaultkeeper/wasm` is ESM-only (no CommonJS fallback), so a copy-paste of the snippet into a default `npm init -y` (CommonJS) project previously failed with `SyntaxError: Cannot use import statement outside a module`. The callout documents adding `"type": "module"` first, so the documented steps now succeed from a fresh project.
  - `SetupOptions.executablePath` JSDoc (and the generated API reference) now states positively that this WASM SDK records the path as a claim label and performs no trust-on-first-use (TOFU) verification — no hashing, manifest check, or throw on a changed/nonexistent path — unlike the TypeScript `vaultkeeper` library's `VaultKeeper.setup()`. Cross-references the behavioral follow-up tracked separately.
  - The `vaultkeeper` README Trust-tiers section now scopes its "requires an explicit executable-trust choice / never silently skips verification" guarantee to the TypeScript library, and notes that `@vaultkeeper/wasm` records `executablePath` as a claim label without running TOFU verification.
  - `SetupOptions.backendType` is now documented as a claim label only (recorded in the token's `bkd` claim) that does not select or route through a functional backend, mirroring the claim-label framing of `executablePath`.

- [#194](https://github.com/mike-north/vaultkeeper/pull/194) [`b2f71bb`](https://github.com/mike-north/vaultkeeper/commit/b2f71bbfad0ee179a3036e17ff50d20da133007e) Thanks [@mike-north](https://github.com/mike-north)! - Guard the WASM SDK's string arguments so a non-string input surfaces a typed, catchable error instead of crashing the process.

  `VaultKeeper` forwarded its arguments straight into WebAssembly with no JS-side type check, so a non-string — a number, a plain object, or (a common mistake) an un-awaited `setup()` Promise — reached wasm-bindgen's string marshaling and aborted the process with an opaque `VaultError: memory access out of bounds` fault. A malformed token _string_ by contrast already yielded a clean `InvalidTokenError`.

  Every wrapper method that forwards a string into WASM now validates the JS type at the boundary, before the value crosses into WebAssembly:
  - `authorize(jwe)` throws `InvalidTokenError` on a non-string `jwe` (joining the malformed-token-string case under one catchable type).
  - `setup(secretName, secretValue)`, `store(id, secret)`, `retrieve(id)`, and `delete(id)` throw `TypeError` on a non-string argument, naming the offending method and parameter.

- [#90](https://github.com/mike-north/vaultkeeper/pull/90) [`741a5fa`](https://github.com/mike-north/vaultkeeper/commit/741a5fafababcfa07d61a21bc853c84beeb60965) Thanks [@mike-north](https://github.com/mike-north)! - Bring `@vaultkeeper/wasm` into the API-report/docs pipeline: `pnpm generate:api-report` now covers the package and `docs/api/` gains generated reference pages for its exports.

- [#206](https://github.com/mike-north/vaultkeeper/pull/206) [`88684f1`](https://github.com/mike-north/vaultkeeper/commit/88684f14bc2128dd907302e4e2e84fc36ee1f78c) Thanks [@mike-north](https://github.com/mike-north)! - Document which WASM SDK methods are async vs. synchronous.

  The `VaultKeeper` surface mixes Promise-returning methods (`setup`, `store`, `retrieve`, `delete`, `doctor`, and the `createVaultKeeper` factory) with synchronous ones (`authorize`, `config`, `rotateKey`, `revokeKey`, `dispose`), which was the root cause of the "forgot to `await` `setup()`" confusion. The README now includes an API methods table marking each method's kind, alongside the existing runtime guard that rejects a Promise passed where a string is expected.

## 0.2.1

### Patch Changes

- [#35](https://github.com/mike-north/vaultkeeper/pull/35) [`5a907e1`](https://github.com/mike-north/vaultkeeper/commit/5a907e138ba336dc7da140170950c93b1c7f43ee) Thanks [@mike-north](https://github.com/mike-north)! - Patch release to verify end-to-end publishing pipeline after release infrastructure fixes (crates.io gating, workspace dependency version sync, cross-platform compatibility)

## 0.2.0

### Minor Changes

- [#29](https://github.com/mike-north/vaultkeeper/pull/29) [`4a5314a`](https://github.com/mike-north/vaultkeeper/commit/4a5314a226ffeaef839b91338c062b14564486fb) Thanks [@mike-north](https://github.com/mike-north)! - Add WASM-backed SDK wrapping the Rust core compiled to WebAssembly. Provides createVaultKeeper factory, doctor checks, JWE token setup/authorize, key rotation/revocation, and secret store/retrieve/delete via a Node.js host platform bridge.
