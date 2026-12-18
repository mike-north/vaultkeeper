---------------------------- MODULE AuditLog ----------------------------
(***************************************************************************)
(* A finite model of secret-release audit publication. The concrete sink is *)
(* the native JSON Lines file. CurrentAuditedOps identifies pinned release  *)
(* paths already routed through an AuditSink; CoverAllReleases represents   *)
(* the proposed rule that every release surface use the same gate.          *)
(*                                                                         *)
(* An operation enters at "ready" after its authorization decision has been *)
(* accepted and, for a keeper read, after custody returned material to the  *)
(* keeper. It has not released that material to a resolver, caller, child,   *)
(* network request, or JavaScript boundary.                                 *)
(*                                                                         *)
(* File bytes are sequences of begin/body/end tokens. A complete record is  *)
(* derived from three adjacent tokens; no action sets a safety-result flag.  *)
(* Splitting the append makes write_all's possible multiple writes visible. *)
(* The file lock, rather than assumed write atomicity, prevents cooperating  *)
(* writers from interleaving those fragments.                               *)
(***************************************************************************)
EXTENDS FiniteSets, Integers, Sequences, TLC

CONSTANTS
  Ops,                    \* Bounded secret-release attempts.
  CurrentAuditedOps,      \* Pinned paths already routed through AuditSink.
  NoOp,                   \* Sentinel for no lock owner.
  CoverAllReleases,       \* Proposed: every release path uses the sink.
  FailClosed,             \* Audit error cannot become release readiness.
  SerializeAppends,       \* Cooperating writers hold one append lock.
  DurableAppend           \* Successful sync establishes crash durability.

ASSUME
  /\ Ops # {}
  /\ IsFiniteSet(Ops)
  /\ CurrentAuditedOps \subseteq Ops
  /\ NoOp \notin Ops
  /\ CoverAllReleases \in BOOLEAN
  /\ FailClosed \in BOOLEAN
  /\ SerializeAppends \in BOOLEAN
  /\ DurableAppend \in BOOLEAN

TokenKinds == {"begin", "body", "end"}
Tokens == [op : Ops, kind : TokenKinds]

Pcs == {
  "ready", "encoded", "opened", "waiting", "locked", "tail-checked",
  "begin-written", "body-written", "line-written", "file-synced",
  "acknowledged", "direct", "audit-error", "released", "failed", "crashed"
}

ActiveAuditPcs == {
  "encoded", "opened", "waiting", "locked", "tail-checked",
  "begin-written", "body-written", "line-written", "file-synced",
  "acknowledged", "audit-error"
}

LockHoldingPcs == {
  "locked", "tail-checked", "begin-written", "body-written",
  "line-written", "file-synced"
}

TerminalPcs == {"released", "failed", "crashed"}

VARIABLES
  pc,                     \* Exact phase of each release attempt.
  bytes,                  \* Bytes currently observable in the audit file.
  durableBytes,           \* Last whole-file state guaranteed after sync.
  lockOwner,              \* Operation holding the advisory file lock.
  storageCrashUsed        \* Bounds exploration to one storage crash.

vars == <<pc, bytes, durableBytes, lockOwner, storageCrashUsed>>

Init ==
  /\ pc = [o \in Ops |-> "ready"]
  /\ bytes = <<>>
  /\ durableBytes = <<>>
  /\ lockOwner = NoOp
  /\ storageCrashUsed = FALSE

(***************************************************************************)
(* Record representation. The body token represents the complete allow and  *)
(* released event encoded by profile_audit::encode: schema version, request  *)
(* digest, decision, reason, outcome, policy hash, asset version, evidence.  *)
(* Field values are omitted because publication needs their presence and     *)
(* record identity, not their JSON spelling.                                 *)
(***************************************************************************)

BeginToken(o) == [op |-> o, kind |-> "begin"]
BodyToken(o) == [op |-> o, kind |-> "body"]
EndToken(o) == [op |-> o, kind |-> "end"]

TailComplete ==
  IF Len(bytes) = 0
    THEN TRUE
    ELSE bytes[Len(bytes)].kind = "end"

CompleteRecord(o) ==
  \E n \in 1..Len(bytes) :
    /\ n + 2 <= Len(bytes)
    /\ bytes[n] = BeginToken(o)
    /\ bytes[n + 1] = BodyToken(o)
    /\ bytes[n + 2] = EndToken(o)

NeedsAudit(o) == CoverAllReleases \/ o \in CurrentAuditedOps

(***************************************************************************)
(* Release entry and append order. "direct" is a real pinned release only   *)
(* when coverage is disabled. With coverage enabled, the same operation is  *)
(* routed through the audit protocol before release.                         *)
(***************************************************************************)

BeginReleaseAttempt(o) ==
  /\ pc[o] = "ready"
  /\ pc' = [pc EXCEPT ![o] = IF NeedsAudit(o) THEN "encoded" ELSE "direct"]
  /\ UNCHANGED <<bytes, durableBytes, lockOwner, storageCrashUsed>>

OpenAuditFile(o) ==
  /\ pc[o] = "encoded"
  /\ pc' = [pc EXCEPT ![o] = "opened"]
  /\ UNCHANGED <<bytes, durableBytes, lockOwner, storageCrashUsed>>

WaitForAppendLock(o) ==
  /\ pc[o] = "opened"
  /\ pc' = [pc EXCEPT ![o] = "waiting"]
  /\ UNCHANGED <<bytes, durableBytes, lockOwner, storageCrashUsed>>

AcquireAppendLock(o) ==
  /\ pc[o] = "waiting"
  /\ (~SerializeAppends \/ lockOwner = NoOp)
  /\ pc' = [pc EXCEPT ![o] = "locked"]
  /\ lockOwner' = IF SerializeAppends THEN o ELSE lockOwner
  /\ UNCHANGED <<bytes, durableBytes, storageCrashUsed>>

AcceptCompleteTail(o) ==
  /\ pc[o] = "locked"
  /\ TailComplete
  /\ pc' = [pc EXCEPT ![o] = "tail-checked"]
  /\ UNCHANGED <<bytes, durableBytes, lockOwner, storageCrashUsed>>

(***************************************************************************)
(* An incomplete final line is persistent file state. The real sink returns  *)
(* InvalidData for this operation and every later append. No repair action   *)
(* exists in this model; an operator must repair the file outside the flow.  *)
(***************************************************************************)
RejectIncompleteTail(o) ==
  /\ pc[o] = "locked"
  /\ ~TailComplete
  /\ pc' = [pc EXCEPT ![o] = IF FailClosed THEN "failed" ELSE "audit-error"]
  /\ lockOwner' = NoOp
  /\ UNCHANGED <<bytes, durableBytes, storageCrashUsed>>

AppendRecordBegin(o) ==
  /\ pc[o] = "tail-checked"
  /\ pc' = [pc EXCEPT ![o] = "begin-written"]
  /\ bytes' = Append(bytes, BeginToken(o))
  /\ UNCHANGED <<durableBytes, lockOwner, storageCrashUsed>>

AppendRecordBody(o) ==
  /\ pc[o] = "begin-written"
  /\ pc' = [pc EXCEPT ![o] = "body-written"]
  /\ bytes' = Append(bytes, BodyToken(o))
  /\ UNCHANGED <<durableBytes, lockOwner, storageCrashUsed>>

AppendRecordEnd(o) ==
  /\ pc[o] = "body-written"
  /\ pc' = [pc EXCEPT ![o] = "line-written"]
  /\ bytes' = Append(bytes, EndToken(o))
  /\ UNCHANGED <<durableBytes, lockOwner, storageCrashUsed>>

SyncAuditFile(o) ==
  /\ pc[o] = "line-written"
  /\ pc' = [pc EXCEPT ![o] = "file-synced"]
  /\ durableBytes' = IF DurableAppend THEN bytes ELSE durableBytes
  /\ UNCHANGED <<bytes, lockOwner, storageCrashUsed>>

AcknowledgeRecord(o) ==
  /\ pc[o] = "file-synced"
  /\ pc' = [pc EXCEPT ![o] = "acknowledged"]
  /\ lockOwner' = NoOp
  /\ UNCHANGED <<bytes, durableBytes, storageCrashUsed>>

ReleaseAcknowledgedMaterial(o) ==
  /\ pc[o] = "acknowledged"
  /\ pc' = [pc EXCEPT ![o] = "released"]
  /\ UNCHANGED <<bytes, durableBytes, lockOwner, storageCrashUsed>>

ReleaseDirectMaterial(o) ==
  /\ pc[o] = "direct"
  /\ pc' = [pc EXCEPT ![o] = "released"]
  /\ UNCHANGED <<bytes, durableBytes, lockOwner, storageCrashUsed>>

ReleaseAfterAuditError(o) ==
  /\ ~FailClosed
  /\ pc[o] = "audit-error"
  /\ pc' = [pc EXCEPT ![o] = "released"]
  /\ UNCHANGED <<bytes, durableBytes, lockOwner, storageCrashUsed>>

(***************************************************************************)
(* Ordinary errors and process crashes can occur at every audit I/O phase.   *)
(* A process crash releases its advisory lock but leaves already-written     *)
(* bytes, including an incomplete final line, in the file.                   *)
(***************************************************************************)

ClearOwnedLock(o) == IF lockOwner = o THEN NoOp ELSE lockOwner

AuditIoFailure(o) ==
  /\ pc[o] \in ActiveAuditPcs \ {"acknowledged", "audit-error"}
  /\ pc' = [pc EXCEPT ![o] = IF FailClosed THEN "failed" ELSE "audit-error"]
  /\ lockOwner' = ClearOwnedLock(o)
  /\ UNCHANGED <<bytes, durableBytes, storageCrashUsed>>

CrashOperation(o) ==
  /\ pc[o] \in ActiveAuditPcs \cup {"ready", "direct"}
  /\ pc' = [pc EXCEPT ![o] = "crashed"]
  /\ lockOwner' = ClearOwnedLock(o)
  /\ UNCHANGED <<bytes, durableBytes, storageCrashUsed>>

(***************************************************************************)
(* A storage crash restores the last whole state established by a successful *)
(* modeled sync. This intentionally does not model an unsynced partial write  *)
(* surviving as a torn tail; the negative durability check concerns loss of  *)
(* an acknowledged record, not a claim about storage tear behavior.          *)
(***************************************************************************)
StorageCrash ==
  /\ ~storageCrashUsed
  /\ pc' = [o \in Ops |-> IF pc[o] \in TerminalPcs THEN pc[o] ELSE "crashed"]
  /\ bytes' = durableBytes
  /\ lockOwner' = NoOp
  /\ storageCrashUsed' = TRUE
  /\ UNCHANGED durableBytes

Next ==
  \/ \E o \in Ops :
       \/ BeginReleaseAttempt(o)
       \/ OpenAuditFile(o)
       \/ WaitForAppendLock(o)
       \/ AcquireAppendLock(o)
       \/ AcceptCompleteTail(o)
       \/ RejectIncompleteTail(o)
       \/ AppendRecordBegin(o)
       \/ AppendRecordBody(o)
       \/ AppendRecordEnd(o)
       \/ SyncAuditFile(o)
       \/ AcknowledgeRecord(o)
       \/ ReleaseAcknowledgedMaterial(o)
       \/ ReleaseDirectMaterial(o)
       \/ ReleaseAfterAuditError(o)
       \/ AuditIoFailure(o)
       \/ CrashOperation(o)
  \/ StorageCrash

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* ReleasedRecordsComplete is the release gate: every released operation has *)
(* one adjacent begin/body/end record in the modeled file. NoStuck is a       *)
(* lock-state invariant, not scheduler fairness or eventual completion.       *)
(***************************************************************************)

TypeOK ==
  /\ pc \in [Ops -> Pcs]
  /\ bytes \in Seq(Tokens)
  /\ durableBytes \in Seq(Tokens)
  /\ lockOwner \in Ops \cup {NoOp}
  /\ storageCrashUsed \in BOOLEAN

ReleasedRecordsComplete ==
  \A o \in Ops : pc[o] = "released" => CompleteRecord(o)

NoStuck ==
  \A o \in Ops :
    pc[o] = "waiting" =>
      \/ ~SerializeAppends
      \/ lockOwner = NoOp
      \/ \E holder \in Ops :
           /\ lockOwner = holder
           /\ pc[holder] \in LockHoldingPcs
=============================================================================
