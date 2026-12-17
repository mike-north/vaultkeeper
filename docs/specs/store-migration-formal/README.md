# File-store v1-to-v2 migration

A TLA+ model of the file store's in-place conversion from unbound v1
envelopes to v2 envelopes authenticated under their entry ids. The model is
pinned to commit
[`ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5`](https://github.com/mike-north/vaultkeeper/tree/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5).

## Properties

- **P1 — crash recovery:** after a crash, and after a migration rerun, every
  non-deleted secret remains recoverable at its latest successfully stored
  value from the live entry or durable migration backup.
- **P2 — mutation durability:** the live entry always represents the latest
  successful store or delete, and a successful delete leaves no same-id
  migration backup that can revive the deleted value.
- **P3 — id integrity:** every value a current or previous-release reader can
  return was stored under the requested id.
- **P4 — completed format:** migration success establishes an all-v2 store in
  which every entry opens under its id, and later successful writes preserve
  that format claim.

These properties are asserted directly, without weaker substitutes. In
particular, P2 covers both live restoration and retained `.backup-v1` entries.

## Reading the results

The pinned code states that the store must not be written while a migration
runs, and `FileBackend::migrate` has no public caller at that commit. Under that
condition the crash and failed-restore configurations hold all four properties.
Every failing configuration breaks the condition: a second writer, a second
migration, or a previous release writes during the run. Nothing in the code
enforces the condition, so a public migrate command needs the exclusion and the
release ordering described under each counterexample.

The model covers migration only. It does not model the period in which a release
refuses older entries but offers no migrate command; in that period an existing
entry cannot be read.

## Code represented

The entry abstraction preserves format version, originating id, plaintext
identity, and publication identity. Publication identity distinguishes two
ciphertexts for the same plaintext, which is necessary to state a safe
compare-before-restore rule.

The native operation order comes from
[`FileBackend::migrate`, lines 145–283](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L145-L283):

1. list names and read each original;
2. classify stale entries and create verified v2 replacements in memory;
3. write every original to the shared `.backup-v1` directory;
4. for each stale entry, read and compare the live bytes, then separately
   publish the replacement;
5. read and verify every captured path;
6. on failure, republish every original whose replacement completed;
7. on success, delete each backup and write `.format`.

Failure restoration is the unconditional publication at
[`file.rs:288–310`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L288-L310).
The separate `verify_all` traversal is represented by the same list/read/open
semantics from
[`file.rs:323–341`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L323-L341).

The pure format step follows
[`vaultkeeper-store-format:265–332`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-store-format/src/lib.rs#L265-L332).
It authenticates v1 before re-encryption, preserves an already-current entry,
and binds v2 to the id. The WASM wrapper remains a pure, no-file-I/O adapter
([`store-migration.ts:24–57`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/packages/vaultkeeper-wasm/src/store-migration.ts#L24-L57));
the model therefore assigns file ordering to its caller, not the WASM
function.

Current Rust store publication is
[`file.rs:1356–1362`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L1356-L1362),
current deletion is
[`file.rs:1408–1493`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L1408-L1493),
and the TypeScript backend's current v2 publication is
[`file-backend.ts:470–510`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/packages/vaultkeeper/src/backend/file-backend.ts#L470-L510).
The mixed-release actor writes and reads the earlier three-field v1 format
described at
[`vaultkeeper-store-format:13–19`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-store-format/src/lib.rs#L13-L19).

Each persistent operation is a separate transition. A crash may follow any
list, read, backup write, compare, rename publication, verification read,
restore publication, backup removal, or marker write. Private stage creation
and cleanup are property-preserving stutters: a stage name is neither returned
by readers nor consumed by migration, while the intervening rename is the
modeled publication boundary.

## Run

Needs Java 11 or later and `tla2tools.jar`. From this directory, substitute a
fresh metadata directory and one configuration name:

```sh
java -cp tla2tools.jar tlc2.TLC -deadlock -workers 1 \
  -metadir "$TMPDIR/tlc-mig-<name>" \
  -config StoreMigration_<name>.cfg StoreMigration.tla
```

## Observed results

Every row below is an observed TLC result with one worker.

| Configuration | Variation | Result |
|---|---|---|
| `crash_rerun` | one crash at any migration phase, then a second run over the surviving live files, marker, and existing backup | passes P1–P4; 185 distinct states |
| `failure_restore` | one injected I/O or verification failure, including a failed restore publication | passes P1–P4; 89 distinct states |
| `current_store` | one concurrent current-release store | fails P2; 48 distinct states reached before the counterexample |
| `current_delete` | one concurrent current-release delete | fails P2; 25 distinct states reached before the counterexample |
| `restore_race` | a current store after replacement, followed by failure restoration | fails P2; 74 distinct states reached before the counterexample |
| `second_migrate` | two concurrent migrations, with an injected failure and restore | fails P4; 2,773 distinct states reached before the counterexample |
| `old_release` | a previous-release v1 write after marker publication but before success returns | fails P4; 28 distinct states reached before the counterexample |
| `fixed_current` | coordinated current writers, deleters, two migrations, crashes, reruns, failures, and backup invalidation | passes P1–P4; 557,373 distinct states |
| `fixed_mixed_release` | the same protocol, also honored by a previous release that becomes marker-aware | passes P1–P4; 2,906,536 distinct states |

P3 held in every explored variation. It does not rescue P2: returning an
older value that really was once stored under the id is still loss of the
latest successful store or resurrection after delete.

## Counterexamples and smallest fixes

### Current store: P2

Observed interleaving:

1. Migration reads `a = old`, backs it up, and its equality read still sees
   `old` ([`file.rs:223–243`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L223-L243)).
2. A current Rust or TypeScript store publishes `a = new` and reports success.
3. Migration publishes the replacement derived from `old` at
   [`file.rs:244`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L244),
   overwriting `new`.

The smallest direct fix for this check/use race is a true atomic
compare-and-replace of the exact original bytes. Because ordinary filesystem
rename does not provide that primitive, the smallest implementable protocol is
store-wide cross-process exclusion covering migration and entry mutation.

### Current delete and backup: P2

Observed interleaving:

1. Migration copies `a = old` to `.backup-v1/a`
   ([`file.rs:221–228`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L221-L228)).
2. Concurrent delete removes the live `a` and reports success.
3. The old value remains in the migration backup. A failed migration keeps
   that backup; only the success path attempts to remove it
   ([`file.rs:267–279`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L267-L279)).

The smallest fix is to make same-id backup invalidation part of a successful
store or delete while holding the shared protocol. A delete cannot report
success while an older restorable copy for that id remains.

### Restore after a successful store: P2

Observed interleaving:

1. Migration publishes both v2 replacements.
2. A current writer publishes a newer `a` and reports success.
3. A verification I/O failure takes the restore path
   ([`file.rs:247–270`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L247-L270)).
4. Restore unconditionally republishes the captured old `a`
   ([`file.rs:295–302`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L295-L302)).

The smallest direct fix is atomic conditional restore: restore only if the
live bytes are exactly the ciphertext that this migration published. The
passing protocol uses both that ownership check and store-wide exclusion;
another non-atomic read-then-rename would recreate the same race.

### Concurrent second migration: P4

Observed interleaving:

1. Migration 1 publishes both v2 entries, encounters a failure, and begins
   restoring.
2. Migration 2 lists and reads both entries while they are still v2
   ([`file.rs:145–185`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L145-L185)).
3. Migration 1 restores `a` to v1.
4. Migration 2 follows its already-computed `stale.is_empty()` branch, writes
   `.format`, and reports success without reading the entries again
   ([`file.rs:186–195`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L186-L195)).

The smallest fix is to serialize migrations with the same store-wide
protocol. Re-running verification alone is insufficient without exclusion,
because restoration can race after any verification read.

### Previous-release writer: P4

Observed interleaving:

1. Migration verifies all captured paths, removes backups, and publishes
   `.format` ([`file.rs:247–279`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L247-L279)).
2. Before the migration future returns, a previous release—unaware of
   `.format`—successfully publishes a v1 entry.
3. Migration reports success at
   [`file.rs:280–283`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L280-L283)
   with that v1 entry live.

No unilateral change in the new release can make an already-running old writer
honor a new lock or marker. The smallest compatible fix is release sequencing:
first backport a shared migration/mutation protocol to the previous release,
including marker-aware v2 writes (or refusal to report a v1 write as
successful); enable migration only after that protocol is deployed. The
`fixed_mixed_release` result checks that contract rather than assuming it.

## Scope

- Two ids suffice to expose per-entry ordering, partial progress, verification
  order, and mixed v1/v2 snapshots. Each configured mutator runs once; both
  migrations can traverse both ids in either order.
- File contents are abstract authenticated envelopes. AES-GCM, JSON, random IV
  generation, UTF-8 parsing, key repair, aliases, permissions, and directory
  fallback are outside the ordering question.
- A completed entry publication is one atomic rename, matching
  `publish_file`; no directory-wide atomicity or lock is assumed.
- The proposed `FixedProtocol` is a specification of the minimum coordination
  boundary demonstrated by the counterexamples. It is not present in the
  pinned implementation.
