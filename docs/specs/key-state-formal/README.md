# Formal model of the `keys.enc` key-state protocol

`KeyState.tla` models the shared-directory read-modify-write protocol for token
key rotation and emergency revocation. It includes:

- the `keys.enc.lock` marker used by the native CLI, TypeScript library, and
  WASM Node host;
- the marker's 30-second stale threshold, crash residue, and atomic
  move-aside takeover;
- the native CLI's outer `keys.enc.oslock`, which the operating system releases
  on process exit;
- TypeScript and WASM writers that use the marker without the OS lock;
- the marker and exact-envelope fence before publication;
- the later unconditional `keys.enc` rename, including the residual mixed-runtime
  takeover race between the fence and rename;
- rotation, which makes the old current key the grace-period key; and
- emergency revocation, which replaces the current key and removes the previous
  key immediately.

The passing configuration adds an atomic compare-and-publish condition to the
final replacement. That is a protocol hardening explored by the model, not a
claim about the current implementation.

## Properties

| Id | TLA+ property | Meaning |
|---|---|---|
| P1 | `RevokedKeysStayUnusable` | After emergency revocation reports success, every key it removed remains absent from both the current and grace-period positions. |
| P2 | `SuccessfulChangesRemain` | The published envelope causally includes every mutation that has reported success. `diskEffects` is ghost lineage used only to state this property. |
| P3 | `CrashedHolderNeverBlocksWriters` | If another writer is waiting on a crashed marker holder, the marker is eventually reclaimed or no live writer remains waiting. |

Two additional checks capture current hardening gaps rather than the three
required properties:

- `NativeCrashReclaimsMarkerPromptly`: a native crash does not leave its marker
  for the stale timeout (#490).
- `NoNativeWriterBlocksOpeningOsLock`: opening `keys.enc.oslock` cannot block on
  a special file before the host validates it (#497).

## Run

Needs Java 11 or later and `tla2tools.jar` (checked with TLC 2.16).

```sh
cd docs/specs/key-state-formal
java -cp tla2tools.jar tlc2.TLC -deadlock -metadir "${TMPDIR:-/tmp}/tlc-ks" \
  -config KeyState_ok.cfg KeyState.tla
```

Replace the configuration filename to run another row. The metadata directory
is outside the worktree. Do not copy TLC states, traces, or metadata into this
directory or commit them.

`-deadlock` disables deadlock reporting because a completed, failed, crashed, or
deliberately blocked writer can be a terminal state. Safety invariants and the
explicit temporal property are still checked.

## Results

All rows were run on 2026-12-16 with TLC 2.16. A failing row is expected to
produce the named counterexample.

| Configuration | Protocol variation | Result actually observed |
|---|---|---|
| `KeyState_ok.cfg` | Mixed native/TypeScript/WASM writers; fence, stale takeover, nonblocking OS-lock open, and atomic compare-and-publish | Pass: 271,367 generated states; 76,315 distinct states; depth 26 |
| `KeyState_current_mixed_revoke.cfg` | Current mixed-runtime locking; final rename is unconditional | Fail: `RevokedKeysStayUnusable`; 64,254 generated states; 19,769 distinct states; depth 16 |
| `KeyState_current_mixed_lost_update.cfg` | Current mixed-runtime locking; final rename is unconditional | Fail: `SuccessfulChangesRemain`; 63,772 generated states; 19,617 distinct states; depth 16 |
| `KeyState_no_fence.cfg` | Marker and envelope fence disabled | Fail: `SuccessfulChangesRemain`; 54,740 generated states; 15,911 distinct states; depth 15 |
| `KeyState_no_stale_takeover.cfg` | Abandoned marker takeover disabled | Fail: `CrashedHolderNeverBlocksWriters`; 21,967 generated states; 7,450 distinct states; liveness trace depth 16 including stuttering |
| `KeyState_current_native_crash_delay.cfg` | Current native crash leaves a fresh marker until it becomes stale | Fail: `NativeCrashReclaimsMarkerPromptly`; 123 generated states; 71 distinct states; depth 5 |
| `KeyState_current_native_fifo.cfg` | Current Unix read-only OS-lock reopen lacks `O_NONBLOCK` | Fail: `NoNativeWriterBlocksOpeningOsLock`; 8 generated and distinct states; depth 3 |

## Counterexamples and smallest fixes

### Current mixed-runtime revocation rollback

The trace has a native rotation pass its fence and then pause long enough (over
30 seconds) for its marker to go stale. A TypeScript revocation takes the marker
over, enters despite the native OS lock, publishes, and reports success. The already
fenced native writer performs its later unconditional rename, restoring the
revoked key as the grace-period key. This is the safety gap tracked by #489.

This is confirmed against the current code. The Rust fence explicitly documents
the gap and mixed-runtime exposure in
`crates/vaultkeeper-core/src/keys/storage.rs:864-891`; the TypeScript lock says
the same in `packages/vaultkeeper/src/keys/state-lock.ts:41-57`. Publication is
the later rename at `crates/vaultkeeper-core/src/keys/storage.rs:2320-2325` and
`packages/vaultkeeper/src/keys/storage.ts:697-706`. The native-only OS lock is
taken at `crates/vaultkeeper-core/src/keys/storage.rs:1812-1824`, while the
default host contract used by WASM supplies no OS lock at
`crates/vaultkeeper-core/src/backend/types.rs:297-335`.

Smallest protocol fix: make the final replacement atomic with the exact
envelope/version comparison, and return a retryable lock error on mismatch. The
same guarantee could instead come from making TypeScript and WASM take the same
OS lock, but Node.js has no built-in cross-platform file-lock API. A plain
re-read followed by rename is not sufficient; that is the current gap.

### Current mixed-runtime successful change lost

The trace has a native rotation publish and report success. A TypeScript writer
that prepared from the older envelope then performs its unconditional rename;
the published lineage no longer contains the successful native change.

This is the same code-confirmed fence-to-rename window, checked against P2
instead of P1. The smallest fix is the same atomic compare-and-publish operation.

### Fence removed

The trace displaces a marker before the second writer checks it. With the fence
disabled, that writer proceeds after another mutation has published and erases
the reported change.

The current code already contains the smallest fix: retain both halves of the
fence. Rust checks marker ownership and the exact envelope at
`crates/vaultkeeper-core/src/keys/storage.rs:897-931`; TypeScript checks them at
`packages/vaultkeeper/src/keys/state-lock.ts:625-640` and
`packages/vaultkeeper/src/keys/storage.ts:651-672`.

### Stale takeover removed

The trace crashes a marker holder while another writer waits, advances the
marker to stale, and then stutters forever because no takeover action exists.

The current code already contains the smallest fix: retain the two-read,
atomic-rename takeover in `crates/vaultkeeper-core/src/keys/storage.rs:1226-1290`
and `packages/vaultkeeper/src/keys/state-lock.ts:287-329`.

### Native crash recovery delay

The trace takes both native locks and crashes. The OS lock disappears, but the
fresh marker remains until the 30-second stale transition. P3 still passes in
the ordinary configuration because recovery is bounded; this counterexample
shows only the avoidable delay from #490.

The delay is confirmed at `crates/vaultkeeper-core/src/keys/storage.rs:676-716`
and `crates/vaultkeeper-core/src/keys/storage.rs:726-736`. The current marker is
`<epoch ms>-<nonce>`, without a PID, at
`crates/vaultkeeper-core/src/keys/storage.rs:938-982`; therefore the open issue's
proposed PID check needs a compatible marker extension before it can be used.

Smallest fix: add a versioned same-scope PID to new markers, keep accepting old
markers, and reclaim a marker immediately only when its scope matches and its
PID is confirmed dead. Foreign-scope and legacy markers must retain the stale
timeout.

### Native OS-lock FIFO

The trace places a mode-0400 FIFO at `keys.enc.oslock`. The read-write open gets
`EACCES`, then the read-only fallback blocks before the later regular-file check.

This is confirmed at `crates/vaultkeeper-cli/src/host.rs:1991-2018`: the fallback
uses `O_NOFOLLOW` but not `O_NONBLOCK`, and validation happens only after open at
`crates/vaultkeeper-cli/src/host.rs:1936-1945`.

Smallest fix: add `libc::O_NONBLOCK` to both Unix fallback opens. The existing
regular-file check then rejects the FIFO without waiting.

## Action-to-code mapping

| Model action | Repository behavior |
|---|---|
| `Begin` | Public mutation entry points: `crates/vaultkeeper-core/src/vault.rs:402-454`; `packages/vaultkeeper/src/vault.ts:1232-1297` |
| `BlockOpeningOsLock` | Unix OS-lock open fallback and later validation: `crates/vaultkeeper-cli/src/host.rs:1936-1945`, `crates/vaultkeeper-cli/src/host.rs:1982-2021` |
| `EnterMarkerProtocol` | Outer OS lock followed by marker lock: `crates/vaultkeeper-core/src/keys/storage.rs:1795-1864`; OS-lock host contract and WASM default: `crates/vaultkeeper-core/src/backend/types.rs:297-335` |
| `AcquireMarker` | Rust acquisition: `crates/vaultkeeper-core/src/keys/storage.rs:1613-1748`; TypeScript acquisition: `packages/vaultkeeper/src/keys/state-lock.ts:395-532`; WASM Node exclusive create: `packages/vaultkeeper-wasm/src/node-host.ts:901-949` |
| `Prepare` | Reload authoritative state, mutate, and prepare replacement: `crates/vaultkeeper-core/src/keys/storage.rs:2014-2058`; `packages/vaultkeeper/src/keys/storage.ts:584-648`; rotation/revocation semantics: `crates/vaultkeeper-core/src/keys/manager.rs:63-84`, `crates/vaultkeeper-core/src/keys/manager.rs:168-180` |
| `RejectRotationInProgress` | Existing previous key refuses another rotation: `crates/vaultkeeper-core/src/keys/manager.rs:63-76`; `packages/vaultkeeper/src/keys/manager.ts:164-202` |
| `Fence` | Rust marker and envelope check: `crates/vaultkeeper-core/src/keys/storage.rs:897-931`; TypeScript marker and envelope checks: `packages/vaultkeeper/src/keys/state-lock.ts:625-640`, `packages/vaultkeeper/src/keys/storage.ts:651-672` |
| `FenceRejects` | Retryable lock failures emitted by the same fence code: `crates/vaultkeeper-core/src/keys/storage.rs:902-930`; `packages/vaultkeeper/src/keys/state-lock.ts:625-639`, `packages/vaultkeeper/src/keys/storage.ts:656-672` |
| `AgeMarker` | Thirty-second stale rule: `crates/vaultkeeper-core/src/keys/storage.rs:676-716`, `crates/vaultkeeper-core/src/keys/storage.rs:1024-1045`; `packages/vaultkeeper/src/keys/state-lock.ts:77-83`, `packages/vaultkeeper/src/keys/state-lock.ts:146-159` |
| `TakeOverStale` | Atomic move-aside, inspect, discard-or-restore: `crates/vaultkeeper-core/src/keys/storage.rs:1226-1290`; `packages/vaultkeeper/src/keys/state-lock.ts:287-329` |
| `DisplaceMarkerInTakeoverRace` | Documented restore-loss residual between fence and rename: `crates/vaultkeeper-core/src/keys/storage.rs:855-891`; `packages/vaultkeeper/src/keys/state-lock.ts:41-57`, `packages/vaultkeeper/src/keys/state-lock.ts:172-186` |
| `Publish` | Write temp, fence, then unconditional replacement rename: `crates/vaultkeeper-core/src/keys/storage.rs:2305-2333`; `packages/vaultkeeper/src/keys/storage.ts:675-706`; native rename: `crates/vaultkeeper-cli/src/host.rs:1699-1718`; WASM Node rename: `packages/vaultkeeper-wasm/src/node-host.ts:1046-1051` |
| `CompareAndPublishRejects` | Proposed atomic form of the current split envelope checks at `crates/vaultkeeper-core/src/keys/storage.rs:917-930` and `packages/vaultkeeper/src/keys/storage.ts:651-672`; no current file operation implements the atomic check-and-replace action |
| `ReleaseAndReport` | Release outcome and saved-state adoption: `crates/vaultkeeper-core/src/keys/storage.rs:1795-1825`, `crates/vaultkeeper-core/src/keys/storage.rs:1907-1921`, `crates/vaultkeeper-core/src/vault.rs:449-454`; `packages/vaultkeeper/src/keys/state-lock.ts:641-660`, `packages/vaultkeeper/src/keys/storage.ts:624-648` |
| `Crash` | Marker intentionally survives cancellation/panic, while OS lock is process-owned: `crates/vaultkeeper-core/src/keys/storage.rs:718-736`, `crates/vaultkeeper-core/src/keys/storage.rs:1837-1844`; native guard release on exit: `crates/vaultkeeper-cli/src/host.rs:1906-1911` |

## Model switches

| Constant | Meaning |
|---|---|
| `NativeWriters` | Writers that take `keys.enc.oslock` before the marker protocol. |
| `FenceChecksMarker` | Require the marker and exact envelope read by the writer to remain current at the fence. |
| `AtomicCompareAndPublish` | Make the final version comparison and replacement one atomic action. This is not current behavior. |
| `EnableStaleTakeover` | Permit a waiter to reclaim a stale marker by move-aside. |
| `EnableTakeoverRace` | Permit the documented fresh-marker displacement/restore-loss race around stale takeover. |
| `ReclaimDeadNativePid` | Remove a native holder's marker immediately when the modeled PID is known dead. This is not current behavior. |
| `NonblockingOsLockOpen` | Prevent the Unix permission fallback from blocking on a FIFO. This is not current behavior. |

## Limits

- The two `current_mixed` failures need only a writer that stalls past the stale
  threshold (`EnableTakeoverRace = FALSE`). With the switch on, the model lets a
  fresh marker be displaced without first requiring a stale one, which is
  broader than the code allows. The passing configuration keeps it on.
- TLC explores three writers, one mutation per writer, one initial key, and at
  most one grace-period key. It exhaustively explores that finite abstraction,
  not an unbounded deployment.
- `diskVersion` represents exact authenticated envelope bytes. Encryption,
  wrapping-key management, JSON retention, filesystem durability after a
  successful system call, ACLs, and malicious same-UID writers are outside the
  model.
- The model treats key usability as what a fresh read of the shared `keys.enc`
  exposes. The production vaults' fingerprint-driven cache reload is not
  modeled.
- Marker creation and move-aside are atomic actions. Empty-marker creation,
  tombstones, aside sweeping, retry jitter, wait-budget timeouts, and release
  errors are omitted because they refine availability without closing the
  fence-to-rename safety gap.
- `AgeMarker` abstracts the 30-second wall-clock threshold into one transition.
  It proves eventual recovery under weak fairness but does not measure 30
  seconds or the 10-second per-call wait budget.
- The #497 generic-error tombstone difference and TypeScript `stat` versus
  `lstat` follow-ups are not modeled. They can delay recovery or broaden which
  filesystem object is inspected, but the model covers the issue's separate
  native FIFO indefinite-block path directly.
- Atomic compare-and-publish is a specification point. The model does not claim
  that Node.js or the current `HostPlatform` already provides the required
  primitive.
