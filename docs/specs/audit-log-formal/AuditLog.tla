---------------------------- MODULE AuditLog ----------------------------
(***************************************************************************)
(* A finite model of secret-release audit publication. The concrete sink is *)
(* the native JSON Lines file; CurrentAuditedOps identifies paths that reach *)
(* that sink at the pinned revision. CoverAllReleases represents a proposed  *)
(* routing rule for the native token, TypeScript, and WASM release paths.     *)
(*                                                                         *)
(* An operation enters at "ready" after its authorization decision has been *)
(* accepted and, for a keeper read, after custody has returned material to   *)
(* the keeper. It has not released that material to the resolver, caller, or *)
(* child. The modeled order is encode, open the configured path, acquire its *)
(* advisory lock, check the existing tail, append a complete JSON line, sync *)
(* the file, sync publication, acknowledge, and only then release.           *)
(*                                                                         *)
(* File bytes are sequences of begin/body/end tokens. A complete record is   *)
(* derived from three adjacent tokens; no action sets a safety-result flag.  *)
(* Splitting the append makes write_all's possible multiple writes visible.  *)
(* The per-inode lock, rather than assumed write atomicity, prevents writers *)
(* from interleaving those fragments.                                       *)
(***************************************************************************)
EXTENDS FiniteSets, Integers, Sequences, TLC

CONSTANTS
  Ops,                    \* Bounded secret-release attempts.
  CurrentAuditedOps,      \* Pinned paths already routed through AuditSink.
  Inodes,                 \* Bounded file identities available to rotation.
  InitialInode,           \* Owner-only regular file at the configured path.
  NoOp,                   \* Sentinel for no handle and no lock owner.
  CoverAllReleases,       \* Proposed: every release path uses the sink.
  FailClosed,             \* Audit error cannot become release readiness.
  SerializeAppends,       \* Cooperating writers lock the opened inode.
  DurableAppend,          \* Successful syncs establish crash durability.
  StableAuditPath         \* Rotation retains old segments under the root.

ASSUME
  /\ Ops # {}
  /\ IsFiniteSet(Ops)
  /\ CurrentAuditedOps \subseteq Ops
  /\ Inodes # {}
  /\ IsFiniteSet(Inodes)
  /\ InitialInode \in Inodes
  /\ NoOp \notin Ops \cup Inodes
  /\ CoverAllReleases \in BOOLEAN
  /\ FailClosed \in BOOLEAN
  /\ SerializeAppends \in BOOLEAN
  /\ DurableAppend \in BOOLEAN
  /\ StableAuditPath \in BOOLEAN

TokenKinds == {"begin", "body", "end"}
Tokens == [op : Ops, kind : TokenKinds]

Pcs == {
  "ready", "encoded", "opened", "waiting", "locked", "tail-checked",
  "begin-written", "body-written", "line-written", "file-synced",
  "directory-synced", "acknowledged", "direct", "audit-error",
  "released", "failed", "crashed"
}

ActiveAuditPcs == {
  "encoded", "opened", "waiting", "locked", "tail-checked",
  "begin-written", "body-written", "line-written", "file-synced",
  "directory-synced", "acknowledged", "audit-error"
}

LockHoldingPcs == {
  "locked", "tail-checked", "begin-written", "body-written",
  "line-written", "file-synced", "directory-synced"
}

TerminalPcs == {"released", "failed", "crashed"}

VARIABLES
  pc,                     \* Exact phase of each release attempt.
  handle,                 \* Inode opened before any later replacement.
  bytes,                  \* Currently observable bytes of every inode.
  durableBytes,           \* Bytes guaranteed to survive a storage crash.
  pathInode,              \* Inode currently named by the configured path.
  durablePathInode,       \* Last crash-durable configured-path binding.
  reachableInodes,        \* Segments reachable through the configured root.
  durableReachableInodes, \* Crash-durable form of that reachability graph.
  usedInodes,             \* File identities already allocated by rotation.
  lockOwner,              \* Advisory lock owner for each opened inode.
  storageCrashUsed        \* Bounds exploration to one storage crash.

vars ==
  <<pc, handle, bytes, durableBytes, pathInode, durablePathInode,
    reachableInodes, durableReachableInodes, usedInodes, lockOwner,
    storageCrashUsed>>

EmptyBytes == [i \in Inodes |-> <<>>]
NoHandles == [o \in Ops |-> NoOp]
NoLocks == [i \in Inodes |-> NoOp]

Init ==
  /\ pc = [o \in Ops |-> "ready"]
  /\ handle = NoHandles
  /\ bytes = EmptyBytes
  /\ durableBytes = EmptyBytes
  /\ pathInode = InitialInode
  /\ durablePathInode = InitialInode
  /\ reachableInodes = {InitialInode}
  /\ durableReachableInodes = {InitialInode}
  /\ usedInodes = {InitialInode}
  /\ lockOwner = NoLocks
  /\ storageCrashUsed = FALSE

(***************************************************************************)
(* Record representation. The body token represents the complete allow and  *)
(* released event encoded by profile_audit::encode: schema version, request  *)
(* digest, decision, reason, outcome, policy hash, asset version, evidence.  *)
(* The abstraction omits field values because the publication argument needs *)
(* their presence and record identity, not their JSON spelling.              *)
(***************************************************************************)

BeginToken(o) == [op |-> o, kind |-> "begin"]
BodyToken(o) == [op |-> o, kind |-> "body"]
EndToken(o) == [op |-> o, kind |-> "end"]

TailComplete(i) ==
  IF Len(bytes[i]) = 0
    THEN TRUE
    ELSE bytes[i][Len(bytes[i])].kind = "end"

CompleteRecordAt(i, o) ==
  \E n \in 1..Len(bytes[i]) :
    /\ n + 2 <= Len(bytes[i])
    /\ bytes[i][n] = BeginToken(o)
    /\ bytes[i][n + 1] = BodyToken(o)
    /\ bytes[i][n + 2] = EndToken(o)

CompleteOnDisk(o) == \E i \in Inodes : CompleteRecordAt(i, o)

CompleteAndReachable(o) ==
  \E i \in reachableInodes : CompleteRecordAt(i, o)

NeedsAudit(o) == CoverAllReleases \/ o \in CurrentAuditedOps

(***************************************************************************)
(* Release entry and native append order. Direct is a real current path only *)
(* when coverage is disabled. With coverage enabled it follows the same sink *)
(* protocol as the already-audited profile operations.                       *)
(***************************************************************************)

BeginReleaseAttempt(o) ==
  /\ pc[o] = "ready"
  /\ pc' = [pc EXCEPT ![o] = IF NeedsAudit(o) THEN "encoded" ELSE "direct"]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

OpenConfiguredPath(o) ==
  /\ pc[o] = "encoded"
  /\ pc' = [pc EXCEPT ![o] = "opened"]
  /\ handle' = [handle EXCEPT ![o] = pathInode]
  /\ UNCHANGED <<bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

WaitForAppendLock(o) ==
  /\ pc[o] = "opened"
  /\ pc' = [pc EXCEPT ![o] = "waiting"]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

AcquireAppendLock(o) ==
  /\ pc[o] = "waiting"
  /\ handle[o] \in Inodes
  /\ (~SerializeAppends \/ lockOwner[handle[o]] = NoOp)
  /\ pc' = [pc EXCEPT ![o] = "locked"]
  /\ lockOwner' =
       IF SerializeAppends
         THEN [lockOwner EXCEPT ![handle[o]] = o]
         ELSE lockOwner
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, storageCrashUsed>>

AcceptCompleteTail(o) ==
  /\ pc[o] = "locked"
  /\ TailComplete(handle[o])
  /\ pc' = [pc EXCEPT ![o] = "tail-checked"]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

RejectIncompleteTail(o) ==
  /\ pc[o] = "locked"
  /\ ~TailComplete(handle[o])
  /\ pc' = [pc EXCEPT ![o] = IF FailClosed THEN "failed" ELSE "audit-error"]
  /\ lockOwner' = [lockOwner EXCEPT ![handle[o]] = NoOp]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, storageCrashUsed>>

AppendRecordBegin(o) ==
  /\ pc[o] = "tail-checked"
  /\ pc' = [pc EXCEPT ![o] = "begin-written"]
  /\ bytes' = [bytes EXCEPT ![handle[o]] = Append(@, BeginToken(o))]
  /\ UNCHANGED <<handle, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

AppendRecordBody(o) ==
  /\ pc[o] = "begin-written"
  /\ pc' = [pc EXCEPT ![o] = "body-written"]
  /\ bytes' = [bytes EXCEPT ![handle[o]] = Append(@, BodyToken(o))]
  /\ UNCHANGED <<handle, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

AppendRecordEnd(o) ==
  /\ pc[o] = "body-written"
  /\ pc' = [pc EXCEPT ![o] = "line-written"]
  /\ bytes' = [bytes EXCEPT ![handle[o]] = Append(@, EndToken(o))]
  /\ UNCHANGED <<handle, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

SyncAuditFile(o) ==
  /\ pc[o] = "line-written"
  /\ pc' = [pc EXCEPT ![o] = "file-synced"]
  /\ durableBytes' =
       IF DurableAppend
         THEN [durableBytes EXCEPT ![handle[o]] = bytes[handle[o]]]
         ELSE durableBytes
  /\ UNCHANGED <<handle, bytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

SyncAuditDirectory(o) ==
  /\ pc[o] = "file-synced"
  /\ pc' = [pc EXCEPT ![o] = "directory-synced"]
  /\ durablePathInode' = IF DurableAppend THEN pathInode ELSE durablePathInode
  /\ durableReachableInodes' =
       IF DurableAppend THEN reachableInodes ELSE durableReachableInodes
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, reachableInodes,
       usedInodes, lockOwner, storageCrashUsed>>

AcknowledgeRecord(o) ==
  /\ pc[o] = "directory-synced"
  /\ pc' = [pc EXCEPT ![o] = "acknowledged"]
  /\ lockOwner' = [lockOwner EXCEPT ![handle[o]] = NoOp]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes,
       storageCrashUsed>>

ReleaseAcknowledgedMaterial(o) ==
  /\ pc[o] = "acknowledged"
  /\ pc' = [pc EXCEPT ![o] = "released"]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

ReleaseDirectMaterial(o) ==
  /\ pc[o] = "direct"
  /\ pc' = [pc EXCEPT ![o] = "released"]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

ReleaseAfterAuditError(o) ==
  /\ ~FailClosed
  /\ pc[o] = "audit-error"
  /\ pc' = [pc EXCEPT ![o] = "released"]
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes, lockOwner,
       storageCrashUsed>>

(***************************************************************************)
(* Failures and crashes. An ordinary error may occur at every I/O boundary.  *)
(* A fail-closed writer terminates without release. A process crash also     *)
(* releases its advisory lock but cannot resume. A storage crash restores    *)
(* only state established by modeled synchronization; released operations    *)
(* remain released, making post-release record loss observable as an         *)
(* invariant violation rather than a separate flag.                          *)
(***************************************************************************)

ClearOwnedLocks(o) ==
  [i \in Inodes |-> IF lockOwner[i] = o THEN NoOp ELSE lockOwner[i]]

AuditIoFailure(o) ==
  /\ pc[o] \in ActiveAuditPcs \ {"acknowledged", "audit-error"}
  /\ pc' = [pc EXCEPT ![o] = IF FailClosed THEN "failed" ELSE "audit-error"]
  /\ lockOwner' = ClearOwnedLocks(o)
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes,
       storageCrashUsed>>

CrashOperation(o) ==
  /\ pc[o] \in ActiveAuditPcs \cup {"ready", "direct"}
  /\ pc' = [pc EXCEPT ![o] = "crashed"]
  /\ lockOwner' = ClearOwnedLocks(o)
  /\ UNCHANGED <<handle, bytes, durableBytes, pathInode, durablePathInode,
       reachableInodes, durableReachableInodes, usedInodes,
       storageCrashUsed>>

StorageCrash ==
  /\ ~storageCrashUsed
  /\ pc' =
       [o \in Ops |-> IF pc[o] \in TerminalPcs THEN pc[o] ELSE "crashed"]
  /\ bytes' = durableBytes
  /\ pathInode' = durablePathInode
  /\ reachableInodes' = durableReachableInodes
  /\ lockOwner' = NoLocks
  /\ storageCrashUsed' = TRUE
  /\ UNCHANGED <<handle, durableBytes, durablePathInode,
       durableReachableInodes, usedInodes>>

(***************************************************************************)
(* Rotation is a legitimate cooperating operation, not an attacker action.  *)
(* The current single-file path forgets the old inode. StableAuditPath models *)
(* a proposed configured root (for example, a directory plus durable index)  *)
(* that retains every segment while selecting a fresh append target.         *)
(***************************************************************************)

RotateAuditPath(newInode) ==
  /\ newInode \in Inodes \ usedInodes
  /\ pathInode' = newInode
  /\ reachableInodes' =
       IF StableAuditPath
         THEN reachableInodes \cup {newInode}
         ELSE {newInode}
  /\ durablePathInode' = newInode
  /\ durableReachableInodes' =
       IF StableAuditPath
         THEN durableReachableInodes \cup {newInode}
         ELSE {newInode}
  /\ usedInodes' = usedInodes \cup {newInode}
  /\ UNCHANGED <<pc, handle, bytes, durableBytes, lockOwner,
       storageCrashUsed>>

Next ==
  \/ \E o \in Ops :
       \/ BeginReleaseAttempt(o)
       \/ OpenConfiguredPath(o)
       \/ WaitForAppendLock(o)
       \/ AcquireAppendLock(o)
       \/ AcceptCompleteTail(o)
       \/ RejectIncompleteTail(o)
       \/ AppendRecordBegin(o)
       \/ AppendRecordBody(o)
       \/ AppendRecordEnd(o)
       \/ SyncAuditFile(o)
       \/ SyncAuditDirectory(o)
       \/ AcknowledgeRecord(o)
       \/ ReleaseAcknowledgedMaterial(o)
       \/ ReleaseDirectMaterial(o)
       \/ ReleaseAfterAuditError(o)
       \/ AuditIoFailure(o)
       \/ CrashOperation(o)
  \/ \E i \in Inodes : RotateAuditPath(i)
  \/ StorageCrash

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Properties. Completeness and reachability are deliberately separate: a   *)
(* detached rotated inode can still contain a complete record while failing  *)
(* the configured-path obligation. NoStuck is present in every configuration *)
(* and describes lock-state recoverability, not scheduler progress.          *)
(***************************************************************************)

TypeOK ==
  /\ pc \in [Ops -> Pcs]
  /\ handle \in [Ops -> Inodes \cup {NoOp}]
  /\ bytes \in [Inodes -> Seq(Tokens)]
  /\ durableBytes \in [Inodes -> Seq(Tokens)]
  /\ pathInode \in Inodes
  /\ durablePathInode \in Inodes
  /\ reachableInodes \subseteq Inodes
  /\ durableReachableInodes \subseteq Inodes
  /\ pathInode \in reachableInodes
  /\ durablePathInode \in durableReachableInodes
  /\ usedInodes \subseteq Inodes
  /\ InitialInode \in usedInodes
  /\ pathInode \in usedInodes
  /\ lockOwner \in [Inodes -> Ops \cup {NoOp}]
  /\ storageCrashUsed \in BOOLEAN

ReleasedRecordsComplete ==
  \A o \in Ops : pc[o] = "released" => CompleteOnDisk(o)

ReleasedRecordsReachable ==
  \A o \in Ops : pc[o] = "released" => CompleteAndReachable(o)

NoStuck ==
  \A o \in Ops :
    pc[o] = "waiting" =>
      \/ ~SerializeAppends
      \/ lockOwner[handle[o]] = NoOp
      \/ \E holder \in Ops :
           /\ lockOwner[handle[o]] = holder
           /\ handle[holder] = handle[o]
           /\ pc[holder] \in LockHoldingPcs
=============================================================================
