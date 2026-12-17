# File-store v1-to-v2 migration

A TLA+ model of the file store's in-place conversion from unbound v1
envelopes to v2 envelopes authenticated under their entry ids. The model is
pinned to commit
[`ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5`](https://github.com/mike-north/vaultkeeper/tree/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5).

## Properties

- **P1 — recovery:** in every modeled state, every non-deleted secret remains
  recoverable at its latest successfully stored value from the live entry or
  a completed migration-backup write. P1 is not gated on reaching a crash,
  failure, or rerun state.
- **P2 — mutation durability:** the live entry always represents the latest
  successful store or delete, and a successful delete leaves no same-id
  migration backup that can revive the deleted value.
- **P3 — id integrity:** provided every initial v1 file is named for the id
  under which its plaintext was stored, every value a current or
  previous-release reader can return was stored under the requested id.
- **P4 — completed format:** migration success establishes an all-v2 store in
  which every entry opens under its id, and later successful writes preserve
  that format claim.

These properties are asserted directly, without weaker substitutes. In
particular, P2 covers both live restoration and retained `.backup-v1` entries.

## Reading the results

The pinned code's warning not to write the store during migration is necessary
but not sufficient.

With no migration-time writer, no second migration, an accurate legacy-entry
listing, correctly named initial v1 files, and no later mutation of an id whose
backup survived, the crash/rerun and injected-failure configurations hold
P1–P4. Those conditions say only what the explored configurations establish;
they do not turn `.backup-v1` or `.format` into a transactional protocol.

Excluding concurrent writers still leaves two current-code failures:

- a failed or crashed run, or an ignored backup-cleanup error, can leave an old
  same-id backup; a later ordinary delete does not remove it, and an all-v2
  rerun writes `.format` and removes no backups;
- best-effort `list()` can omit a v1 entry whose read or ownership
  classification fails, allowing migration to publish `.format` and return
  success while that v1 entry remains.

The passing fixed configurations add the conditions the counterexamples
require: store-wide migration/mutation exclusion, conditional restore,
same-id backup invalidation before a mutation reports success, strict
migration listing, and—when an earlier release can still write—the shared
marker-aware protocol and release ordering. These are proposed contracts, not
claims about the pinned implementation.

P3 has a separate initial-state premise. A v1 envelope authenticates no id, so
neither migration nor the model can prove that a v1 file has the right name.
If two v1 files were swapped before migration, migration would decrypt each
under the id derived from its filename and bind the plaintext to that wrong id
in v2. P3 therefore does not cover such an input.

The model's crash boundary is a process crash, not a power-loss guarantee.
Migration uses `HostPlatform::write_file` for backup and marker writes, and
that interface promises neither atomic publication nor crash durability. An
interrupted backup write is modeled as damaged and is never credited to P1;
an interrupted marker write may leave the marker path occupied because the
code later tests only its existence. A completed write remains available to a
modeled rerun, but the README makes no stronger durability claim.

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
7. on success, attempt to delete each backup while ignoring every unlink
   error, then write `.format`.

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

Legacy listing is best-effort per entry: `lists_legacy_entry` returns `false`
when a legacy file read or ownership classification fails, except for the
explicit unsupported-read case
([`file.rs:1582–1609`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L1582-L1609)).
`list()` then omits that name
([`file.rs:1616–1638`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L1616-L1638)).
The listing-omission configuration applies those semantics only to v1 entries;
the fixed variant makes migration fail instead of treating an undecidable
legacy entry as absent.

Backup and marker creation call `HostPlatform::write_file`, whose contract
specifies content and permissions but no atomic or durability guarantee
([`types.rs:214–216`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/types.rs#L214-L216)).
They are therefore not modeled as `publish_file` operations. By contrast,
entry replacement is modeled at the completed atomic publication boundary
provided by `publish_file`.

Each persistent operation is a separate transition. A crash may follow any
list, read, completed backup write, compare, rename publication, verification
read, restore publication, backup removal, or marker-path occupation. The
model also has explicit interrupted backup and marker-write transitions.
Private entry-publication stage creation and cleanup are property-preserving
stutters: a stage name is neither returned by readers nor consumed by
migration, while the intervening rename is the modeled entry-publication
boundary.

Every configuration also checks `NoStuck`: a state with no next step has every
migration finished, so no execution is silently cut short.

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
| `crash_rerun` | one process crash, including interrupted backup or marker writes, then a second run over surviving state | passes P1–P4; 215 distinct states |
| `failure_restore` | one injected I/O or verification failure, including a failed restore publication | passes P1–P4; 93 distinct states |
| `empty_store` | a store with no entries | passes P1–P4; 4 distinct states |
| `post_failure_delete` | a failed run retains completed backups; an ordinary delete runs only after failure | fails P2; 27 distinct states reached before the counterexample |
| `cleanup_failure_delete` | one ignored backup-unlink error, migration success, then an ordinary delete | fails P2; 40 distinct states reached before the counterexample |
| `cleanup_crash_rerun` | crash strictly between two cleanup steps, delete the id whose backup survived, then an all-v2 rerun that did not list that id | fails `P2AfterRerun`; 42 distinct states reached before the counterexample |
| `fixed_post_run` | shared protocol plus same-id backup invalidation, with failures, ignored cleanup errors, a cleanup crash, delete, and rerun | passes P1–P4; 181 distinct states |
| `listing_omission` | best-effort listing omits one v1 entry and migration returns success after marking the partially migrated store | fails P4; 12 distinct states reached before the counterexample |
| `fixed_listing` | migration fails when that legacy entry cannot be classified | passes P1–P4; 4 distinct states |
| `current_store` | one concurrent current-release store | fails P1; the counterexample state also falsifies P2; 50 distinct states reached |
| `current_delete` | one concurrent current-release delete | fails P2; 25 distinct states reached before the counterexample |
| `restore_race` | a current store after replacement, followed by failure restoration | fails P1; the counterexample state also falsifies P2; 78 distinct states reached |
| `second_migrate` | two concurrent migrations, with an injected failure and restore | fails P4; 2,954 distinct states reached before the counterexample |
| `old_release` | a previous-release v1 write after marker publication but before success returns | fails P4; 28 distinct states reached before the counterexample |
| `fixed_current` | coordinated current writers, deleters, two migrations, crashes, reruns, failures, strict listing, and backup invalidation | passes P1–P4; 684,557 distinct states |
| `fixed_mixed_release` | the same protocol, also honored by a previous release that becomes marker-aware | passes P1–P4; 3,588,576 distinct states |

P1 was evaluated from the initial state onward in every passing configuration;
`failure_restore` no longer passes through an unchecked P1 antecedent. P3 held
in every explored variation under its stated initial-name precondition. It
does not rescue P2: returning an older value that really was once stored under
the id is still loss of the latest successful store or resurrection after
delete.

## Counterexamples and smallest fixes

### Post-run backup retention: P2

Three observed configurations reach the same defect without a writer running
concurrently with migration:

1. `post_failure_delete` completes the backup writes, injects a migration
   failure, restores the live entry, and returns failure with `.backup-v1/a`
   still present. A later ordinary delete removes live `a` but does not inspect
   `.backup-v1`, so the old secret remains there.
2. `cleanup_failure_delete` reaches the success cleanup loop. The unlink of
   `.backup-v1/a` fails, but the implementation discards that result with
   `let _ = ...`; migration publishes `.format` and returns success. A later
   ordinary delete again leaves the old secret.
3. `cleanup_crash_rerun` deletes one backup, crashes before deleting the
   second, and then deletes the live id whose backup survived. The rerun lists
   only the remaining live v2 id, takes the all-current branch, writes the
   marker, and returns success. A run that finds nothing to migrate removes no
   backups, so every surviving backup stays.

These behaviors follow the backup, cleanup, and marker order at
[`file.rs:221–283`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L221-L283)
and ordinary deletion at
[`file.rs:1408–1493`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L1408-L1493).

The smallest fix is to make same-id backup invalidation part of every
successful store or delete under the shared protocol. If invalidation fails,
the mutation cannot report success. `fixed_post_run` checks that rule across
failure, ignored migration cleanup errors, a cleanup crash, delete, and rerun.

### Legacy-list omission: P4

`lists_legacy_entry` treats most per-entry read and ownership-classification
errors as “do not list this name.” Migration consumes that best-effort result.
The observed counterexample omits v1 `a`, migrates and verifies `b`, deletes
`b`'s backup, publishes `.format`, and returns success with v1 `a` still live.
If a later listing can classify `a`, the marker check refuses to migrate it at
[`file.rs:196–205`](https://github.com/mike-north/vaultkeeper/blob/ae8a52b049e4ef43acc70e030a5f75ab29c6d5b5/crates/vaultkeeper-core/src/backend/file.rs#L196-L205).

The smallest fix is a strict migration traversal, separate from user-facing
best-effort listing if that behavior must remain: a legacy entry read or
classification error must fail migration before `.format` can be written.
`fixed_listing` checks that fail-closed behavior.

### Current store: P1 and P2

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

### Concurrent current delete and backup: P2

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

### Restore after a successful store: P1 and P2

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
- Initial v1 entries satisfy P3's explicit filename premise. The model does
  not claim that v1 cryptography can validate it; swapped initial files are
  outside P3 and would be rebound to the wrong ids by migration.
- A completed entry publication is one atomic rename, matching
  `publish_file`; no directory-wide atomicity or lock is assumed.
- Backup and marker writes are not entry publications. Interrupted writes are
  represented separately, and completed writes have only process-crash
  persistence in this model, not a power-loss durability guarantee.
- The proposed `FixedProtocol` is a specification of the minimum coordination
  boundary demonstrated by the counterexamples. It is not present in the
  pinned implementation.
