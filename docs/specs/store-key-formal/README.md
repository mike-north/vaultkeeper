# File-store master-key lifecycle

A TLA+ model of the two persistent master keys used by vaultkeeper's file
stores. The model is pinned to commit
[`73149c57b573c3d98991982afebdc154717976d5`](https://github.com/mike-north/vaultkeeper/tree/73149c57b573c3d98991982afebdc154717976d5).

- `<store>/.key` seals file-backend secrets and TypeScript signing identities.
- `<config>/.keys.wrap` seals native and WASM signing identities.

The layer split has already moved the backend implementations named in older
documents from `vaultkeeper-core` into `vaultkeeper-custody`. The model follows
their current locations. It deliberately does not model the vault key,
`keys.enc`, vault-key rotation, grace periods, the revocation generation
counter, JWE leases or the blocklist: the layer-split design says those are to
be deleted
([`003-layer-split.md:478–488`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/docs/specs/003-layer-split.md#L478-L488)).
`.keys.wrap` remains in scope because current native and WASM signing
identities are sealed under it independently of the retiring token state.

## Properties

- **Readable until deleted.** From the instant a secret or signing-identity
  record is durably published—even before its caller receives success—the
  record is present and opens under the active master key until its durable
  deletion completes. `ReadableUntilDeleted` states this directly.
- **One key per domain.** Two live records in the same domain never depend on
  different raw keys. `OneKeyPerDomain` separates this split-brain exclusion
  from the per-record readability claim.
- **No unfinished terminal state.** If the protocol has no enabled next step,
  every attempted operation is at `done`. `NoStuck` checks this without
  mistaking harmless persistent cleanup residue for a running operation.
- **Fail-closed unsupported host.** A host without no-replace publication may
  not initialize a key or publish a record. `UnsupportedHostRefuses` checks
  that its refusal leaves an already-readable record in the other domain and
  all initial key state unchanged.
- **Fail-closed broken key with records.** A missing or malformed key that
  already has a dependent record is not replaced. `BrokenKeyWithRecordsRefuses`
  checks that the key, records and committed-record set remain unchanged.
- **Fail-closed non-atomic repair host.** The strengthened repair variation
  refuses a host whose replacement rename is not atomic.
  `NonAtomicRepairHostRefuses` checks that the refusal changes no durable
  state; this variation is a proposed protection, not current code behavior.

`TypeOK` also checks that the configured native, TypeScript and WASM process
sets partition the actors, that every actor has exactly one record-writing
role, and that every modeled value remains in its declared domain.

## Preconditions

The safety claim has these explicit environmental and host preconditions:

1. All processes that share a key path use the same correct passphrase, or the
   same explicit development-only plain-key policy. A missing or wrong
   passphrase is `BackendLocked`, not malformed key material, and returns
   before creation, repair or record publication
   ([Rust unlock: lines 198–313](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/key_unlock.rs#L198-L313),
   [TypeScript unlock: lines 143–251](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/util/key-unlock.ts#L143-L251)).
2. `publish_file_if_absent` and `write_file_if_absent` expose either one
   complete file or no destination and never replace a winner. A host that
   cannot provide that operation refuses initialization. Repair replacement
   uses a genuine atomic rename. These are host contracts, not filesystem
   assumptions: the default `rename_file` is a non-atomic read-write-delete
   copy and `supports_atomic_rename` defaults to false
   ([`HostPlatform`, lines 271–303](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/backend/types.rs#L271-L303)).
   At the pinned commit, `repair_key` calls `rename_file` without checking
   `supports_atomic_rename`, so atomic repair rename is a precondition on
   persistent hosts today, while `fixed_refuse_nonatomic_repair` models a
   fail-closed check the code does not yet make
   ([`persistent_key.rs:451–466`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L451-L466)).
3. A read used immediately before sealing honors the publication-settlement
   contract: it cannot return bytes that an in-progress guarded rename is
   about to replace
   ([`HostPlatform::read_file`, lines 153–176](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/backend/types.rs#L153-L176)).
   That settlement covers the guarded publication fallback, not the unlocked
   repair rename in `repair_key`.
4. Native, TypeScript and WASM configurations that are meant to share a store
   resolve to the same physical key and record paths. Path alias attacks,
   hard-link checks and permissions are enforced by code but abstracted from
   this ordering model.
5. Configurations that assert `ReadableUntilDeleted` start absent, with one
   complete established key, or with malformed/interrupted key bytes and no
   dependent record; the separate record-guard configurations start with
   missing and malformed keys beside dependent records and assert refusal
   instead, because those records are already unreadable. The implementation
   also fails closed if a sealed-record directory cannot be inspected.
   Deliberate external deletion or replacement after initialization is
   outside the lifecycle actors.
6. A completed file operation persists across a modeled process crash. This
   is not a power-loss or filesystem-durability claim.

The model does not assume `write_file` is atomic. The negative
`unsafe_write_file` variation exposes a partial destination between its two
write steps. Current master-key creation does not use that operation.

## Code represented

The shared Rust key helper implements both `.key` and `.keys.wrap`:

1. read and unlock the active path;
2. after an absent or malformed read, scan every dependent record location,
   failing closed if one exists or cannot be classified;
3. after an empty scan of an absent key, generate a candidate and atomically
   publish it without replacement; a loser rereads the winner;
4. atomically elect one named repair candidate (`.k.r` or `.keys.wrap.r`);
5. reread the active key, because another process may have repaired it;
6. if it is still malformed, publish a complete private stage and atomically
   rename it over the active path;
7. best-effort delete the named candidate, then return the active key.

After either a creation or repair scan finds a dependent record, the model is
deliberately stricter than the code: it refuses immediately, while the code
rereads the key and adopts it if a concurrent writer has made it valid
([`persistent_key.rs:383–401`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L383-L401)).

That order is
[`open_key_for_write_with`, lines 183–212](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L183-L212),
the sealed-record guard at
[`persistent_key.rs:369–418`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L369-L418),
and publication and repair at
[`persistent_key.rs:421–473`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L421-L473).

The file backend includes both ordinary secret entries and TypeScript signing
entries in `.key`'s dependent-record scan, then seals and atomically replaces
the record only after the key is established
([`file.rs:856–913`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/backend/file.rs#L856-L913),
[`file.rs:1480–1488`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/backend/file.rs#L1480-L1488)).
Native and WASM signing enrollment includes native signing records in
`.keys.wrap`'s scan, derives the signing seal key, then publishes the new
identity without replacement
([`signing_store.rs:195–230`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/backend/signing_store.rs#L195-L230),
[`signing_store.rs:547–622`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/backend/signing_store.rs#L547-L622)).

The TypeScript library has the same guarded creation and shared-candidate
repair order
([`at-rest.ts:752–852`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/util/at-rest.ts#L752-L852)).
Its file backend puts secrets and TypeScript signing identities under the same
`.key`
([`file-backend.ts:389–430`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/backend/file-backend.ts#L389-L430),
[`file-backend.ts:493–541`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/backend/file-backend.ts#L493-L541),
[`file-backend.ts:1144–1215`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/backend/file-backend.ts#L1144-L1215)).

The built-in native publisher writes and syncs a private stage before a
hard-link no-replace election, with a locked no-replace rename fallback for
ordinary publication
([`host.rs:1048–1217`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-cli/src/host.rs#L1048-L1217)).
The TypeScript publisher follows the same stage-before-link/rename order
([`publish-file.ts:220–336`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/util/publish-file.ts#L220-L336)).
`createNodeHost()` supplies the WASM bridge's no-replace operations
([`node-host.ts:788–857`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper-wasm/src/node-host.ts#L788-L857),
[`node-host.ts:973–1026`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper-wasm/src/node-host.ts#L973-L1026)).
When its filesystem methods are overridden, the locked publication fallback
relies on the custom `writeFile` contract to persist complete stage bytes and
the custom `renameFile` contract to replace the destination atomically
([`node-host.ts:982–1025`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper-wasm/src/node-host.ts#L982-L1025)).
A custom WASM host with neither publication callback gets
`LockingNotSupported` without a write
([`wasm_impl.rs:750–783`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-wasm/src/wasm_impl.rs#L750-L783),
[`wasm_impl.rs:946–971`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-wasm/src/wasm_impl.rs#L946-L971)).

Each read, scan, candidate publication, active reread, stage publication,
rename, candidate deletion and record publication is a separate model
transition. A bounded process crash may occur before or after each transition;
a bounded I/O failure occurs before a file operation takes effect. A crash
after effect but before acknowledgement is represented by taking the completed
operation and then crashing. Private repair stages persist across crashes but
are not read as active keys or records.

## The repaired `NoStuck` result

The original `current_repair` configuration failed `NoStuck`, but the code
does not get stuck in that trace. The observed interleaving was:

1. two processes read the malformed active key and pass the empty-record scan;
2. the first publishes candidate A, installs A as active, deletes the
   candidate and completes its record;
3. the lagging process publishes candidate B after the candidate path becomes
   free, rereads the active key and correctly adopts A;
4. its best-effort unlink of candidate B fails; both operations still finish.

Both implementations intentionally ignore that unlink error
([Rust `repair_key`, lines 447–473](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L447-L473),
[TypeScript `repairWrapKey`, lines 827–852](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/util/at-rest.ts#L827-L852)).
An already-valid active key is authoritative, and if it later becomes
malformed the sealed-record scan refuses to use any repair candidate while a
dependent record exists. Candidate B is therefore residue, not an unfinished
operation. `NoStuck` was corrected to require completion of every process,
without requiring best-effort residue to equal the active key. The unchanged
current-code variation then passed all invariants.

`fixed_repair_cleanup` separately models a stronger optional cleanup contract:
a later active-key read removes a stale alternative candidate, and cleanup
cannot fail. It is not needed for the readability result.

## Run

Needs Java 11 or later and `tla2tools.jar`. From this directory, substitute a
fresh metadata directory and one configuration name:

```sh
java -cp tla2tools.jar tlc2.TLC -deadlock -workers 1 \
  -metadir "$TMPDIR/tlc-mk-<name>" \
  -config StoreKey_<name>.cfg StoreKey.tla
```

## Observed results

Every row below is an observed TLC run with one worker.

| Configuration | Variation | Result |
|---|---|---|
| `current_creation_crash` | two current `.key` initializers, one crash and one I/O failure per process | passes all invariants; 15,032 distinct states |
| `current_wrap_creation` | native and WASM processes concurrently create `.keys.wrap` and enroll identities | passes all invariants; 249 distinct states |
| `current_mixed` | native secret, TypeScript identity and WASM identity writers run together across both key domains | passes all invariants; 2,739 distinct states |
| `current_repair` | two current repairers, shared candidate, active reread, best-effort cleanup, crashes and I/O failures | passes all invariants; 129,960 distinct states |
| `current_record_guard` | a missing `.key` and malformed `.keys.wrap` each have a dependent record, with the guard enabled | passes `TypeOK`, `NoStuck` and `BrokenKeyWithRecordsRefuses`; 9 distinct states |
| `unsupported_host` | a custom WASM first-use writer lacks no-replace publication while an established identity in the other domain must remain readable | passes all invariants including `UnsupportedHostRefuses`; 6 distinct states |
| `unsafe_write_file` | two initializers write directly through non-atomic `write_file` | fails `ReadableUntilDeleted`; 231 distinct states reached before the counterexample |
| `fixed_atomic_publish` | replace raw creation with atomic no-replace publication and loser reread | passes all invariants; 249 distinct states |
| `unsafe_independent_candidate` | only shared repair-candidate election is disabled; the active reread remains enabled | fails `ReadableUntilDeleted`; 279 distinct states reached before the counterexample |
| `unsafe_no_active_recheck` | only the active reread is disabled; shared candidate election remains enabled | fails `ReadableUntilDeleted`; 443 distinct states reached before the counterexample |
| `fixed_shared_repair` | elect one shared candidate and reread active before replacement | passes all invariants; 661 distinct states |
| `unsafe_nonatomic_repair` | current repair runs on a host whose rename is the default non-atomic copy | fails `ReadableUntilDeleted`; 527 distinct states reached before the counterexample |
| `fixed_refuse_nonatomic_repair` | repair refuses that non-atomic host before candidate election | passes all invariants including `NonAtomicRepairHostRefuses`; 5 distinct states |
| `unsafe_no_record_guard` | the missing/malformed-key initial state runs with the dependent-record guard disabled | fails `BrokenKeyWithRecordsRefuses`; 16 distinct states reached before the counterexample |
| `fixed_repair_cleanup` | current repair plus guaranteed cleanup and later stale-candidate reconciliation | passes all invariants; 97,010 distinct states |

Every configuration includes `NoStuck`; each failing row identifies the other
invariant that TLC reported first. The record-guard configurations intentionally
do not assert `ReadableUntilDeleted`, because their dependent records start
without a usable key; they assert durable refusal instead.

## Counterexamples and smallest fixes

### Direct `write_file` creation

Observed user-level interleaving:

1. Native and WASM processes both read an absent `.key` and generate different
   candidates.
2. Native finishes writing key A, seals a secret under A, and durably publishes
   that secret.
3. WASM begins a raw write of key B over `.key`. The destination now contains
   partial bytes, so the already-successful secret is unreadable. Completing
   the write would leave B active and lose A instead.

This is exactly why the `write_file` host method has no atomicity promise and
is not a valid creation primitive. Current code instead calls complete,
no-replace publication through
[`persistent_key.rs:421–434`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L421-L434).

The smallest fix is the `fixed_atomic_publish` contract already implemented by
the built-in runtimes: write a complete private stage, atomically publish it
only if the active path is absent, and make every loser reread the winner.
That fixed configuration passes.

### Missing key beside a sealed record

The `unsafe_no_record_guard` configuration starts with both a missing `.key`
beside a file record and a malformed `.keys.wrap` beside a signing record. The
counterexample TLC reported takes the missing-key branch: the writer scans the
existing file record, proceeds because the guard is disabled, publishes a new
`.key`, and immediately violates `BrokenKeyWithRecordsRefuses` by changing the
active key. With the guard enabled, `current_record_guard` refuses both actors
and passes.

### Independent repair candidate only

Observed user-level interleaving:

1. Native and WASM both read a malformed `.key` and observe no dependent
   record.
2. Native chooses A and WASM chooses B; both still perform their active-key
   reread while the path is malformed.
3. Native atomically installs A, seals a secret under A, and publishes it.
4. WASM atomically installs B after its earlier reread.
5. The successful secret remains on disk but A is lost, so it is unreadable.

TLC therefore shows that the active reread alone is insufficient: candidate
election must also be shared.

### Active reread only

Observed user-level interleaving:

1. Native publishes shared candidate A, installs it, removes the candidate,
   and publishes a secret sealed under A.
2. A lagging WASM repairer publishes fresh candidate B after the candidate
   path becomes free and reads B.
3. With the active reread disabled, WASM atomically installs B over A.
4. The successful secret remains on disk but A is lost, so it is unreadable.

TLC therefore also shows that shared election alone is insufficient: the
active reread must remain enabled.

The current shared algorithm is at
[`persistent_key.rs:436–473`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/crates/vaultkeeper-custody/src/util/persistent_key.rs#L436-L473)
and its TypeScript counterpart is
[`at-rest.ts:808–852`](https://github.com/mike-north/vaultkeeper/blob/73149c57b573c3d98991982afebdc154717976d5/packages/vaultkeeper/src/util/at-rest.ts#L808-L852).

The smallest fix is their two-part contract: elect a shared named candidate
without replacement and reread the active path before installing it. The
reread is still necessary because a lagging repairer can publish a fresh
candidate after the first repairer installs the active key and removes the
earlier candidate. `fixed_shared_repair` checks both parts and passes.

### Non-atomic repair rename

Observed user-level interleaving:

1. Two processes on a custom native host elect the same repair candidate and both pass the active
   reread while `.key` is malformed.
2. The first completes the default copy-style replacement, seals a secret, and
   publishes it under the repaired key.
3. The second begins copying its complete private stage over `.key`; the destination
   becomes partial before the copy completes.
4. The already-published secret is temporarily unreadable even though both
   repairers selected the same raw key.

Current code relies on a genuinely atomic host rename. The modeled smallest
fail-closed change checks that capability before candidate election;
`fixed_refuse_nonatomic_repair` passes, but that check is not present at the
pinned commit.

## Scope and limits

- Two actors in one key domain suffice to expose first-creation and repair
  races. `current_mixed` adds all three runtime classes and both domains.
- Raw keys, wrapped key files, malformed bytes, partial bytes and records are
  abstract values. Argon2id, AES-GCM, HKDF, ML-DSA, random collisions and
  zeroization are not modeled.
- The sealed-record scan is represented by its fail-closed outcome. The larger
  namespace-classification and migration questions are covered by the sibling
  file-store formal models.
- Record publication and deletion are single atomic transitions, matching the
  current stage-and-rename or no-replace boundaries; the unsafe variations
  separately expose partial key destinations. The model does not claim that
  arbitrary `write_file` calls are atomic.
- Each process stores one record and may then delete it. That is enough to
  state the master-key property; values, ids and repeated updates do not
  affect which master key can open a record.
- Crash and I/O-failure counts are bounded to keep the explored state spaces
  finite. TLC checks every interleaving within each configuration's bounds.
