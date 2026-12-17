# Formal model of the `keys.enc` key-state protocol

`KeyState.tla` models the shared-directory read-modify-write protocol for token
key rotation and emergency revocation. It includes:

- the `keys.enc.lock` marker used by the native CLI, TypeScript library, and
  WASM Node host;
- the marker's 30-second stale threshold, crash residue, and atomic
  move-aside takeover;
- the native CLI's outer `keys.enc.oslock`, which the operating system releases
  on process exit, and the `LockingNotSupported` fallback that continues with
  the marker alone;
- TypeScript and WASM writers that use the marker without the OS lock;
- the 10-second wait budget, timed-out calls leaving, and later calls retrying;
- the marker and exact-envelope fence before publication;
- the later unconditional `keys.enc` rename, including the residual mixed-runtime
  takeover race between the fence and rename;
- rotation, which makes the old current key the grace-period key, and expiry,
  which makes a persisted previous key absent from a later load; and
- emergency revocation, which replaces the current key and removes the previous
  key immediately.

The primary passing configuration adds an atomic compare-and-publish condition
to the final replacement. That is a protocol hardening explored by the model,
not a claim about the current implementation. The native fallback configuration
checks only the current `LockingNotSupported` control flow described below.

## Properties

| Id | TLA+ property | Meaning |
|---|---|---|
| P1 | `RevokedKeysStayUnusable` | After emergency revocation reports success, every key it removed remains absent from both the current and grace-period positions. |
| P2 | `SuccessfulChangesRemain` | The published envelope causally includes every mutation that has reported success. `diskEffects` is ghost lineage used only to state this property. |
| P3 | `CrashedHolderEventuallyReclaimed` | While later calls keep arriving, a crashed holder's marker is eventually reclaimed so a later write can enter the critical section. Individual calls may time out before the marker reaches its stale age. |

Two additional checks capture current hardening gaps rather than the three
required properties:

- `NativeCrashReclaimsMarkerPromptly`: a native crash does not leave its marker
  for the stale timeout (#490).
- `NoNativeWriterBlocksOpeningOsLock`: opening `keys.enc.oslock` cannot block on
  a special file before the host validates it (#497).

`NativeFallbackReachesMarkerProtocol` separately checks the current behavior
that a native call proceeds to the shared marker when OS locking is unsupported.

## Run

Needs Java 11 or later and `tla2tools.jar` (checked with TLC 2.16).

```sh
cd docs/specs/key-state-formal
java -cp tla2tools.jar tlc2.TLC -deadlock -metadir "${TMPDIR:-/tmp}/tlc-ks" \
  -workers 1 -config KeyState_ok.cfg KeyState.tla
```

Replace the configuration filename to run another row. The metadata directory
is outside the repository. Do not copy TLC states, traces, or metadata into this
directory or commit them.

`-deadlock` disables deadlock reporting because a completed, failed, crashed, or
deliberately blocked writer can be a terminal state. Safety invariants and the
explicit temporal property are still checked.

## Results

All rows were run on 2026-12-16 with TLC 2.16 and a single TLC worker. A failing
row is expected to produce the named counterexample.

| Configuration | Protocol variation | Result actually observed |
|---|---|---|
| `KeyState_ok.cfg` | Mixed native/TypeScript/WASM writers; fence, stale takeover, nonblocking OS-lock open, and atomic compare-and-publish | Pass: 553,740 generated states; 149,200 distinct states; depth 29 |
| `KeyState_current_native_fallback.cfg` | Current native `LockingNotSupported` fallback continues with the marker alone | Pass: `NativeFallbackReachesMarkerProtocol`; 815,290 generated states; 224,278 distinct states; depth 30 |
| `KeyState_current_mixed_revoke.cfg` | Current mixed-runtime locking; final rename is unconditional | Fail: `RevokedKeysStayUnusable`; 97,234 generated states; 28,532 distinct states; depth 16 |
| `KeyState_current_mixed_lost_update.cfg` | Current mixed-runtime locking; final rename is unconditional | Fail: `SuccessfulChangesRemain`; 96,540 generated states; 28,313 distinct states; depth 16 |
| `KeyState_no_fence.cfg` | Marker and envelope fence disabled | Fail: `SuccessfulChangesRemain`; 81,427 generated states; 22,769 distinct states; depth 15 |
| `KeyState_no_stale_takeover.cfg` | Abandoned marker takeover disabled while calls continue to time out and retry | Fail: `CrashedHolderEventuallyReclaimed`; 52,681 generated states; 15,814 distinct states; repeating timeout/retry trace after state 17 |
| `KeyState_current_native_crash_delay.cfg` | Current native crash leaves a fresh marker until it becomes stale | Fail: `NativeCrashReclaimsMarkerPromptly`; 123 generated states; 71 distinct states; depth 5 |
| `KeyState_current_native_fifo.cfg` | Current Unix read-only OS-lock reopen lacks `O_NONBLOCK` | Fail: `NoNativeWriterBlocksOpeningOsLock`; 8 generated and distinct states; depth 3 |

## Counterexamples and smallest fixes

### Current mixed-runtime revocation rollback

The trace has a native rotation pass its fence and then pause long enough (over
30 seconds) for its marker to go stale. A TypeScript revocation takes the marker
over, enters despite the native OS lock, and publishes. The already
fenced native writer then performs its later unconditional rename, restoring the
revoked key as the grace-period key, and the revocation still reports success.
This is the safety gap tracked by #489.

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

The trace crashes a marker holder, advances the marker to stale, and then
repeats real caller actions: a waiting call exhausts its 10-second budget, a
later call retries, and that call reaches the occupied marker. With takeover
disabled, the 30-second-old marker remains through every retry. The liveness
failure therefore does not depend on TLC stuttering or on one call waiting
longer than production permits.

The current code already contains the smallest fix: retain the two-read,
atomic-rename takeover in `crates/vaultkeeper-core/src/keys/storage.rs:1226-1290`
and `packages/vaultkeeper/src/keys/state-lock.ts:287-329`.

### Native OS-lock fallback

The fallback configuration observes that a native call leaves the optional
OS-lock step and enters the marker protocol when the host reports
`LockingNotSupported`. It does not claim that the current unconditional final
rename has the hardened configuration's safety properties.

This matches `acquire_os_lock` at
`crates/vaultkeeper-core/src/keys/storage.rs:1845-1864`, where only
`LockingNotSupported` becomes `Ok(None)` and every other host error fails the
write. `with_revocation_lock_outcome` then acquires the marker before running
the mutation at `crates/vaultkeeper-core/src/keys/storage.rs:1801-1824`.

### Grace-period expiry

`ExpireGracePeriod` leaves the persisted envelope and its version unchanged,
but makes a later load omit the expired previous key. A later rotation can
therefore prepare a new current/previous pair instead of failing with
`RotationInProgress`.

This matches the load behavior in
`crates/vaultkeeper-core/src/keys/storage.rs:533-563` and hydration behavior in
`crates/vaultkeeper-core/src/keys/manager.rs:108-134`. Rotation also performs
lazy expiry before checking for an in-progress rotation at
`crates/vaultkeeper-core/src/keys/manager.rs:63-83`.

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

Line references on this page are to commit `5d0cce57`.

| Model action | Repository behavior |
|---|---|
| `Begin` | Public mutation entry points: `crates/vaultkeeper-core/src/vault.rs:402-454`; `packages/vaultkeeper/src/vault.ts:1232-1297` |
| `BlockOpeningOsLock` | Unix OS-lock open fallback and later validation: `crates/vaultkeeper-cli/src/host.rs:1936-1945`, `crates/vaultkeeper-cli/src/host.rs:1982-2021` |
| `EnterMarkerProtocol` | Optional outer OS lock followed by marker lock, including the `LockingNotSupported` marker-only branch: `crates/vaultkeeper-core/src/keys/storage.rs:1795-1864`; OS-lock host contract and WASM default: `crates/vaultkeeper-core/src/backend/types.rs:297-335` |
| `AcquireMarker` | Rust acquisition: `crates/vaultkeeper-core/src/keys/storage.rs:1613-1748`; TypeScript acquisition: `packages/vaultkeeper/src/keys/state-lock.ts:395-532`; WASM Node exclusive create: `packages/vaultkeeper-wasm/src/node-host.ts:901-949` |
| `WaitBudgetExpires` | The 10-second wait budget: `crates/vaultkeeper-core/src/keys/storage.rs:693-710`; `packages/vaultkeeper/src/util/publication-lock.ts:70`. The timeout error: `crates/vaultkeeper-core/src/keys/storage.rs:1776-1793`; `packages/vaultkeeper/src/keys/state-lock.ts:516-531` |
| `RetryTimedOutCall` | The timeout error asks the caller to retry (`crates/vaultkeeper-core/src/keys/storage.rs:1776-1793`); a later public mutation call starts the lock protocol again (`crates/vaultkeeper-core/src/vault.rs:402-454`; `packages/vaultkeeper/src/vault.ts:1232-1297`) |
| `ExpireGracePeriod` | Expired previous keys are omitted on load and hydration: `crates/vaultkeeper-core/src/keys/storage.rs:533-563`; `crates/vaultkeeper-core/src/keys/manager.rs:108-134` |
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
| `NativeWriters` | Writers that attempt `keys.enc.oslock` before the marker protocol and use the marker alone when OS locking is unsupported. |
| `FenceChecksMarker` | Require the marker and exact envelope read by the writer to remain current at the fence. |
| `AtomicCompareAndPublish` | Make the final version comparison and replacement one atomic action. This is not current behavior. |
| `EnableStaleTakeover` | Permit a waiter to reclaim a stale marker by move-aside. |
| `EnableTakeoverRace` | Permit the documented fresh-marker displacement/restore-loss race around stale takeover. |
| `ReclaimDeadNativePid` | Remove a native holder's marker immediately when the modeled PID is known dead. This is not current behavior. |
| `NonblockingOsLockOpen` | Prevent the Unix permission fallback from blocking on a FIFO. This is not current behavior. |
| `NativeOsLockSupported` | Whether native OS-lock acquisition is available. When false, a native writer continues with the shared marker alone. |

## Limits

- The two `current_mixed` failures need only a writer that stalls past the stale
  threshold (`EnableTakeoverRace = FALSE`). With the switch on, the model lets a
  fresh marker be displaced without first requiring a stale one, which is
  broader than the code allows. The passing configuration keeps it on.
- TLC explores three writers, at most one requested mutation per writer, one
  initial key, and at most one grace-period key. A timed-out request can make
  later calls, but a completed or failed mutation is not reused. It exhaustively
  explores that finite abstraction, not an unbounded deployment.
- Every configuration has one native writer. Interactions between more than one
  native writer, including multiple native writers using the marker-only
  fallback, are not modeled.
- `diskVersion` represents exact authenticated envelope bytes. Encryption,
  wrapping-key management, JSON retention, filesystem durability after a
  successful system call, ACLs, and malicious same-UID writers are outside the
  model.
- The model treats key usability as what a fresh read of the shared `keys.enc`
  exposes. The production vaults' fingerprint-driven cache reload is not
  modeled.
- The model starts with an existing `keys.enc`; first creation of `keys.enc` is
  not modeled.
- Marker creation and move-aside are atomic actions. Empty-marker creation,
  tombstones, aside sweeping, retry jitter, and release errors are omitted
  because they refine availability without closing the fence-to-rename safety
  gap.
- The revocation counterexample assumes the grace period outlasts the stall.
  Rust grace periods are whole days; a TypeScript configuration with a
  fractional `gracePeriodDays` under 30 seconds could expire the restored key
  before it is observed. The lost-update counterexample does not depend on this.
- `AgeMarker` abstracts the 30-second wall-clock threshold into one transition.
  `WaitBudgetExpires` similarly abstracts each 10-second per-call wait budget.
  The model preserves their ordering consequence—a call can leave before a
  marker becomes stale—but does not measure elapsed seconds.
- `ExpireGracePeriod` abstracts wall-clock passage and persisted-load filtering;
  it does not model a particular grace duration.
- The #497 generic-error tombstone difference and TypeScript `stat` versus
  `lstat` follow-ups are not modeled. They can delay recovery or broaden which
  filesystem object is inspected, but the model covers the issue's separate
  native FIFO indefinite-block path directly.
- Atomic compare-and-publish is a specification point. The model does not claim
  that Node.js or the current `HostPlatform` already provides the required
  primitive.
