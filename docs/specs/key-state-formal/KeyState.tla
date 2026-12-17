----------------------------- MODULE KeyState -----------------------------
(***************************************************************************)
(* keys.enc read-modify-write protocol shared by the native CLI, the       *)
(* TypeScript library, and the WASM Node host.                              *)
(*                                                                         *)
(* Each writer performs at most one rotation or emergency revocation. The  *)
(* on-disk effects set is ghost state: it records which successful changes *)
(* the current keys.enc causally incorporates. The real envelope has no    *)
(* such set; every locked reader carrying the bytes it read forward has the*)
(* same lineage. Losing an entry therefore means a reported change was     *)
(* overwritten by a candidate derived from an older envelope.              *)
(*                                                                         *)
(* NativeWriters try keys.enc.oslock before entering the marker protocol.  *)
(* A host may report that OS locking is unsupported, in which case the     *)
(* native writer continues with the marker alone. Other writers do not     *)
(* observe the OS lock. Every writer still uses the                       *)
(* shared keys.enc.lock marker. A fence checks the marker and disk version,*)
(* but the current implementations rename keys.enc in a later host call.   *)
(* EnableTakeoverRace exposes the documented move-aside/restore race in    *)
(* that gap. AtomicCompareAndPublish represents the narrow hardening in     *)
(* which the final replacement succeeds only for the version that was read.*)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
  Writers,
  NativeWriters,
  InitialKey,
  NoKey,
  NoWriter,
  FenceChecksMarker,
  AtomicCompareAndPublish,
  EnableStaleTakeover,
  EnableTakeoverRace,
  ReclaimDeadNativePid,
  NonblockingOsLockOpen,
  NativeOsLockSupported

VARIABLES
  diskCurrent,          \* Current key published in keys.enc.
  diskPrevious,         \* Grace-period key, or NoKey.
  diskPreviousExpired,  \* Whether the persisted previous key is past grace.
  diskEffects,          \* Ghost lineage of changes incorporated on disk.
  diskVersion,          \* Identity of the exact envelope a writer read.
  pc,                   \* Per-writer protocol phase.
  kind,                 \* Per-writer mutation: rotate or revoke.
  readCurrent,          \* Current key read while the marker was held.
  readPrevious,         \* Previous key read while the marker was held.
  readEffects,          \* Ghost lineage read with the envelope.
  readVersion,          \* Version read with the envelope.
  candidateCurrent,     \* Current key in the prepared replacement.
  candidatePrevious,    \* Previous key in the prepared replacement.
  candidateEffects,     \* Ghost lineage in the replacement.
  markerOwner,          \* Writer named by keys.enc.lock, or NoWriter.
  markerAge,            \* none, fresh, or stale.
  osOwner,              \* Native holder of keys.enc.oslock, or NoWriter.
  reported,             \* Mutations whose calls returned success.
  revoked,              \* Keys invalidated by successful emergency revokes.
  started               \* Writers that began a mutation call.

vars == <<
  diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
  pc, kind, readCurrent, readPrevious, readEffects, readVersion,
  candidateCurrent, candidatePrevious, candidateEffects,
  markerOwner, markerAge, osOwner, reported, revoked, started
>>

Keys == {InitialKey} \cup Writers

PcStates == {
  "idle", "waitingOs", "blockedOsOpen", "waitingMarker", "holding",
  "prepared", "fenced", "published", "done", "failed", "crashed",
  "timedOut"
}

MutationKinds == {"none", "rotate", "revoke"}

(* An expired previous key can remain in the authenticated envelope, but a   *)
(* load discards it before callers can use or carry it into a later write.   *)
Usable(current, previous, previousExpired) ==
  IF previous = NoKey \/ previousExpired THEN {current} ELSE {current, previous}

Init ==
  /\ diskCurrent = InitialKey
  /\ diskPrevious = NoKey
  /\ diskPreviousExpired = FALSE
  /\ diskEffects = {}
  /\ diskVersion = 0
  /\ pc = [w \in Writers |-> "idle"]
  /\ kind = [w \in Writers |-> "none"]
  /\ readCurrent = [w \in Writers |-> NoKey]
  /\ readPrevious = [w \in Writers |-> NoKey]
  /\ readEffects = [w \in Writers |-> {}]
  /\ readVersion = [w \in Writers |-> 0]
  /\ candidateCurrent = [w \in Writers |-> NoKey]
  /\ candidatePrevious = [w \in Writers |-> NoKey]
  /\ candidateEffects = [w \in Writers |-> {}]
  /\ markerOwner = NoWriter
  /\ markerAge = "none"
  /\ osOwner = NoWriter
  /\ reported = {}
  /\ revoked = {}
  /\ started = {}

TypeOK ==
  /\ NativeWriters \subseteq Writers
  /\ diskCurrent \in Keys
  /\ diskPrevious \in Keys \cup {NoKey}
  /\ diskPreviousExpired \in BOOLEAN
  /\ diskPrevious = NoKey => ~diskPreviousExpired
  /\ diskEffects \subseteq Writers
  /\ diskVersion \in Nat
  /\ pc \in [Writers -> PcStates]
  /\ kind \in [Writers -> MutationKinds]
  /\ readCurrent \in [Writers -> Keys \cup {NoKey}]
  /\ readPrevious \in [Writers -> Keys \cup {NoKey}]
  /\ readEffects \in [Writers -> SUBSET Writers]
  /\ readVersion \in [Writers -> Nat]
  /\ candidateCurrent \in [Writers -> Keys \cup {NoKey}]
  /\ candidatePrevious \in [Writers -> Keys \cup {NoKey}]
  /\ candidateEffects \in [Writers -> SUBSET Writers]
  /\ markerOwner \in Writers \cup {NoWriter}
  /\ markerAge \in {"none", "fresh", "stale"}
  /\ osOwner \in NativeWriters \cup {NoWriter}
  /\ reported \subseteq Writers
  /\ revoked \subseteq Keys
  /\ started \subseteq Writers

(***************************************************************************)
(* Mutation lifecycle                                                       *)
(***************************************************************************)

Begin(w, mutation) ==
  /\ pc[w] = "idle"
  /\ mutation \in {"rotate", "revoke"}
  /\ pc' = [pc EXCEPT ![w] = "waitingOs"]
  /\ kind' = [kind EXCEPT ![w] = mutation]
  /\ started' = started \cup {w}
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, osOwner, reported, revoked
     >>

(* Issue #497: without O_NONBLOCK, the Unix permission fallback can wait     *)
(* forever while opening a mode-0400 FIFO, before the regular-file check.   *)
BlockOpeningOsLock(w) ==
  /\ ~NonblockingOsLockOpen
  /\ NativeOsLockSupported
  /\ w \in NativeWriters
  /\ pc[w] = "waitingOs"
  /\ pc' = [pc EXCEPT ![w] = "blockedOsOpen"]
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, osOwner, reported, revoked, started
     >>

(* Native writers acquire the OS lock when supported and otherwise take the *)
(* same marker-only path as TypeScript and WASM. Marker-only writers neither *)
(* acquire nor respect osOwner.                                              *)
EnterMarkerProtocol(w) ==
  /\ pc[w] = "waitingOs"
  /\ IF w \in NativeWriters /\ NativeOsLockSupported
       THEN osOwner = NoWriter
       ELSE TRUE
  /\ pc' = [pc EXCEPT ![w] = "waitingMarker"]
  /\ osOwner' =
       IF w \in NativeWriters /\ NativeOsLockSupported THEN w ELSE osOwner
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, reported, revoked, started
     >>

(* Exclusive marker-file creation admits one writer while the path exists.  *)
AcquireMarker(w) ==
  /\ pc[w] = "waitingMarker"
  /\ markerOwner = NoWriter
  /\ markerOwner' = w
  /\ markerAge' = "fresh"
  /\ pc' = [pc EXCEPT ![w] = "holding"]
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       osOwner, reported, revoked, started
     >>

(* Rotation makes the old current key usable as previous. Emergency revoke  *)
(* replaces the current key and removes every previous key immediately.     *)
Prepare(w) ==
  /\ pc[w] = "holding"
  /\ kind[w] = "revoke" \/ diskPrevious = NoKey \/ diskPreviousExpired
  /\ readCurrent' = [readCurrent EXCEPT ![w] = diskCurrent]
  /\ readPrevious' =
       [readPrevious EXCEPT
          ![w] = IF diskPreviousExpired THEN NoKey ELSE diskPrevious]
  /\ readEffects' = [readEffects EXCEPT ![w] = diskEffects]
  /\ readVersion' = [readVersion EXCEPT ![w] = diskVersion]
  /\ candidateCurrent' = [candidateCurrent EXCEPT ![w] = w]
  /\ candidatePrevious' =
       [candidatePrevious EXCEPT ![w] = IF kind[w] = "rotate" THEN diskCurrent ELSE NoKey]
  /\ candidateEffects' = [candidateEffects EXCEPT ![w] = diskEffects \cup {w}]
  /\ pc' = [pc EXCEPT ![w] = "prepared"]
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, markerOwner, markerAge, osOwner, reported, revoked, started
     >>

(* A second rotation during a grace period fails without changing keys.enc. *)
RejectRotationInProgress(w) ==
  /\ pc[w] = "holding"
  /\ kind[w] = "rotate"
  /\ diskPrevious # NoKey
  /\ ~diskPreviousExpired
  /\ pc' = [pc EXCEPT ![w] = "failed"]
  /\ markerOwner' = IF markerOwner = w THEN NoWriter ELSE markerOwner
  /\ markerAge' = IF markerOwner = w THEN "none" ELSE markerAge
  /\ osOwner' = IF osOwner = w THEN NoWriter ELSE osOwner
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       reported, revoked, started
     >>

(* The production fence checks both the holder marker and the exact envelope *)
(* read under the lock. The disabled variant demonstrates why it is needed. *)
Fence(w) ==
  /\ pc[w] = "prepared"
  /\ (~FenceChecksMarker \/ (markerOwner = w /\ diskVersion = readVersion[w]))
  /\ pc' = [pc EXCEPT ![w] = "fenced"]
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, osOwner, reported, revoked, started
     >>

FenceRejects(w) ==
  /\ pc[w] = "prepared"
  /\ FenceChecksMarker
  /\ (markerOwner # w \/ diskVersion # readVersion[w])
  /\ pc' = [pc EXCEPT ![w] = "failed"]
  /\ markerOwner' = IF markerOwner = w THEN NoWriter ELSE markerOwner
  /\ markerAge' = IF markerOwner = w THEN "none" ELSE markerAge
  /\ osOwner' = IF osOwner = w THEN NoWriter ELSE osOwner
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       reported, revoked, started
     >>

(* A call waiting on either lock returns an error when its shared 10-second  *)
(* budget is exhausted. Dropping a native call also releases its OS lock.   *)
WaitBudgetExpires(w) ==
  /\ \/ (pc[w] = "waitingMarker" /\ markerOwner # NoWriter)
     \/ (pc[w] = "waitingOs" /\ w \in NativeWriters
           /\ NativeOsLockSupported /\ osOwner # NoWriter)
  /\ pc' = [pc EXCEPT ![w] = "timedOut"]
  /\ osOwner' = IF osOwner = w THEN NoWriter ELSE osOwner
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, reported, revoked, started
     >>

(* A timed-out caller may make the same mutation request again. Re-entering *)
(* through waitingOs preserves the native fallback and OS-lock semantics.   *)
RetryTimedOutCall(w) ==
  /\ pc[w] = "timedOut"
  /\ pc' = [pc EXCEPT ![w] = "waitingOs"]
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, osOwner, reported, revoked, started
     >>

(* Grace expiry changes which persisted keys a load exposes without changing*)
(* the authenticated envelope bytes. A later rotation can replace the stale *)
(* previous-key field with a new grace-period key.                          *)
ExpireGracePeriod ==
  /\ diskPrevious # NoKey
  /\ ~diskPreviousExpired
  /\ diskPreviousExpired' = TRUE
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskEffects, diskVersion,
       pc, kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, osOwner, reported, revoked, started
     >>

(***************************************************************************)
(* Stale marker recovery and the residual publication gap                   *)
(***************************************************************************)

AgeMarker ==
  /\ markerOwner # NoWriter
  /\ markerAge = "fresh"
  /\ markerAge' = "stale"
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       pc, kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, osOwner, reported, revoked, started
     >>

WaiterCanChallenge(owner) ==
  \E w \in Writers : w # owner /\ pc[w] = "waitingMarker"

MarkerOnlyWaiterCanChallenge(owner) ==
  \E w \in Writers :
    /\ w # owner
    /\ pc[w] = "waitingMarker"
    /\ (w \notin NativeWriters \/ ~NativeOsLockSupported)

(* A stale marker is moved aside and removed. Native OS locks still serialize*)
(* native waiters; a marker-only waiter can challenge any holder directly. *)
TakeOverStale ==
  /\ EnableStaleTakeover
  /\ markerOwner # NoWriter
  /\ markerAge = "stale"
  /\ WaiterCanChallenge(markerOwner)
  /\ markerOwner' = NoWriter
  /\ markerAge' = "none"
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       pc, kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       osOwner, reported, revoked, started
     >>

(* The documented stale-takeover race can move a newly recreated marker     *)
(* aside. If the holder already fenced, it can still reach its later rename.*)
(* With the fence disabled, displacement just before the check has the same *)
(* effect. A writer without an OS lock can overlap a native OS-lock holder;  *)
(* two native writers with supported OS locking cannot take this action.    *)
DisplaceMarkerInTakeoverRace(w) ==
  /\ EnableTakeoverRace
  /\ markerOwner = w
  /\ MarkerOnlyWaiterCanChallenge(w)
  /\ (pc[w] = "fenced" \/ (~FenceChecksMarker /\ pc[w] = "prepared"))
  /\ markerOwner' = NoWriter
  /\ markerAge' = "none"
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       pc, kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       osOwner, reported, revoked, started
     >>

(***************************************************************************)
(* Publication and completion                                               *)
(***************************************************************************)

(* Current code uses an unconditional atomic rename after the fence. The    *)
(* hardened variant makes the version test and replacement one atomic step. *)
Publish(w) ==
  /\ pc[w] = "fenced"
  /\ (~AtomicCompareAndPublish \/ diskVersion = readVersion[w])
  /\ diskCurrent' = candidateCurrent[w]
  /\ diskPrevious' = candidatePrevious[w]
  /\ diskPreviousExpired' = FALSE
  /\ diskEffects' = candidateEffects[w]
  /\ diskVersion' = diskVersion + 1
  /\ pc' = [pc EXCEPT ![w] = "published"]
  /\ UNCHANGED <<
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       markerOwner, markerAge, osOwner, reported, revoked, started
     >>

CompareAndPublishRejects(w) ==
  /\ pc[w] = "fenced"
  /\ AtomicCompareAndPublish
  /\ diskVersion # readVersion[w]
  /\ pc' = [pc EXCEPT ![w] = "failed"]
  /\ markerOwner' = IF markerOwner = w THEN NoWriter ELSE markerOwner
  /\ markerAge' = IF markerOwner = w THEN "none" ELSE markerAge
  /\ osOwner' = IF osOwner = w THEN NoWriter ELSE osOwner
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       reported, revoked, started
     >>

(* Success is reported after publication and release. A revoke permanently  *)
(* records every key usable in the envelope it replaced.                    *)
ReleaseAndReport(w) ==
  /\ pc[w] = "published"
  /\ pc' = [pc EXCEPT ![w] = "done"]
  /\ reported' = reported \cup {w}
  /\ revoked' =
       IF kind[w] = "revoke"
         THEN revoked \cup Usable(readCurrent[w], readPrevious[w], FALSE)
         ELSE revoked
  /\ markerOwner' = IF markerOwner = w THEN NoWriter ELSE markerOwner
  /\ markerAge' = IF markerOwner = w THEN "none" ELSE markerAge
  /\ osOwner' = IF osOwner = w THEN NoWriter ELSE osOwner
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects, started
     >>

(* A process crash releases the native OS lock automatically but leaves its  *)
(* marker. Optional same-scope PID reclaim removes a native marker at once;  *)
(* the current marker format instead waits for the stale threshold.          *)
Crash(w) ==
  /\ pc[w] \in {"waitingMarker", "holding", "prepared", "fenced", "published"}
  /\ pc' = [pc EXCEPT ![w] = "crashed"]
  /\ osOwner' = IF osOwner = w THEN NoWriter ELSE osOwner
  /\ markerOwner' =
       IF markerOwner = w /\ ReclaimDeadNativePid /\ w \in NativeWriters
         THEN NoWriter
         ELSE markerOwner
  /\ markerAge' =
       IF markerOwner = w /\ ReclaimDeadNativePid /\ w \in NativeWriters
         THEN "none"
         ELSE markerAge
  /\ UNCHANGED <<
       diskCurrent, diskPrevious, diskPreviousExpired, diskEffects, diskVersion,
       kind, readCurrent, readPrevious, readEffects, readVersion,
       candidateCurrent, candidatePrevious, candidateEffects,
       reported, revoked, started
     >>

Next ==
  \/ \E w \in Writers :
       \/ Begin(w, "rotate")
       \/ Begin(w, "revoke")
       \/ BlockOpeningOsLock(w)
       \/ EnterMarkerProtocol(w)
       \/ AcquireMarker(w)
       \/ Prepare(w)
       \/ RejectRotationInProgress(w)
       \/ Fence(w)
       \/ FenceRejects(w)
       \/ WaitBudgetExpires(w)
       \/ RetryTimedOutCall(w)
       \/ DisplaceMarkerInTakeoverRace(w)
       \/ Publish(w)
       \/ CompareAndPublishRejects(w)
       \/ ReleaseAndReport(w)
       \/ Crash(w)
  \/ AgeMarker
  \/ TakeOverStale
  \/ ExpireGracePeriod

(* Fair timeout and retry actions model a stream of later calls without      *)
(* assuming that any one 10-second call waits for the 30-second stale age.   *)
(* Strong fairness for takeover is required because those finite calls make  *)
(* the stale-marker challenge enabled repeatedly rather than continuously.   *)
Spec ==
  Init
  /\ [][Next]_vars
  /\ WF_vars(AgeMarker)
  /\ WF_vars(ExpireGracePeriod)
  /\ (\A w \in Writers : WF_vars(EnterMarkerProtocol(w)))
  /\ (\A w \in Writers : WF_vars(WaitBudgetExpires(w)))
  /\ (\A w \in Writers : WF_vars(RetryTimedOutCall(w)))
  /\ SF_vars(TakeOverStale)

(***************************************************************************)
(* Required properties                                                      *)
(***************************************************************************)

(* P1. Once emergency revoke reports success, none of the keys it removed   *)
(* can reappear as current or grace-period key in keys.enc.                  *)
RevokedKeysStayUnusable ==
  revoked \cap Usable(diskCurrent, diskPrevious, diskPreviousExpired) = {}

(* P2. The current envelope incorporates every mutation that returned       *)
(* success; a stale writer cannot silently erase one.                       *)
SuccessfulChangesRemain == reported \subseteq diskEffects

(* P3. Once a later call encounters a crashed holder, repeated finite-budget *)
(* calls eventually reclaim its marker. Reclamation lets a later write      *)
(* enter the critical section; arbitrary later crashes remain out of scope. *)
CrashedHolderEventuallyReclaimed ==
  \A w \in Writers :
    []((pc[w] = "crashed" /\ markerOwner = w)
       => (([]<>WaiterCanChallenge(w)) => <>(markerOwner # w)))

(***************************************************************************)
(* Current hardening gaps                                                    *)
(***************************************************************************)

(* Issue #490: native crash recovery is eventual, not prompt.               *)
NativeCrashReclaimsMarkerPromptly ==
  \A w \in NativeWriters : pc[w] = "crashed" => markerOwner # w

(* Issue #497: opening the OS lock path must not block before validation.    *)
NoNativeWriterBlocksOpeningOsLock ==
  \A w \in NativeWriters : pc[w] # "blockedOsOpen"

(* A host that reports LockingNotSupported must not strand a native call at *)
(* the optional OS-lock step; the call continues to the shared marker.       *)
NativeFallbackReachesMarkerProtocol ==
  ~NativeOsLockSupported =>
    \A w \in NativeWriters :
      [](pc[w] = "waitingOs" => <>(pc[w] # "waitingOs"))
=============================================================================
