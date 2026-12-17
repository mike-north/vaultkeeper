------------------------- MODULE TrustManifest -------------------------
(***************************************************************************)
(* The trust-manifest protocol shared by the native CLI, TypeScript library,*)
(* and WASM Node host. The manifest is a set of approved executable hashes; *)
(* namespaces and trust tiers are omitted because they do not change the     *)
(* publication or abandoned-lock arguments checked here. The execution      *)
(* argument models TypeScript exec; native run makes no manifest decision.   *)
(*                                                                         *)
(* Writers follow the pinned order. An explicit approval hashes first, then  *)
(* acquires the writer lock, reloads, merges, stages, atomically renames,     *)
(* releases, and reports success. A first-use approval hashes and consults   *)
(* the unlocked manifest, completes the gated operation, then acquires the   *)
(* lock and reclassifies against a fresh load before publishing.             *)
(*                                                                         *)
(* Revoker is a specification actor, not a pinned runtime: the pinned code   *)
(* has no trust revocation path. It makes the required revocation half of P2 *)
(* executable and shows why a future revocation cannot use a current         *)
(* merge-only save helper. EnableRevoker excludes that hypothetical actor    *)
(* from configurations intended to demonstrate present approval behavior.   *)
(***************************************************************************)
EXTENDS FiniteSets, TLC

CONSTANTS
  Writers,
  ExplicitApprovalWriters,
  FirstUseWriters,
  Revoker,
  NoActor,
  NoHash,
  InitialHash,
  ChangedHash,
  ExecutionBoundLauncher,
  SerializeWriters,
  DurablePublication,
  ExactOwnerIdentity,
  ReliableLockRelease,
  DedicatedRevocation,
  EnableRevoker

ASSUME
  /\ Writers # {}
  /\ IsFiniteSet(Writers)
  /\ ExplicitApprovalWriters \subseteq Writers
  /\ FirstUseWriters \subseteq Writers
  /\ Writers = ExplicitApprovalWriters \cup FirstUseWriters
  /\ Revoker \notin Writers
  /\ NoActor \notin Writers \cup {Revoker}
  /\ NoHash \notin Writers \cup {InitialHash, ChangedHash}
  /\ InitialHash # ChangedHash
  /\ InitialHash \notin Writers
  /\ ChangedHash \notin Writers

Actors == Writers \cup {Revoker}
Hashes == Writers \cup {InitialHash, ChangedHash}
ApprovedByUser == Writers \cup {InitialHash}

(* The TypeScript CLI accepts --caller as an unauthenticated assertion. The  *)
(* checked identity and the distinct command receiving the secret therefore  *)
(* have independent hashes; no model relation authenticates the assertion as *)
(* the process that invoked the CLI.                                         *)
AssertedCallerHash == InitialHash
SpawnedCommandHash == ChangedHash

Sources == {"none", "explicit", "first-use", "revoke"}
Pcs == {
  "idle", "hash-explicit", "hash-first-use", "consult", "gated",
  "waiting", "loaded", "prepared", "staged", "published", "report",
  "done", "failed", "crashed", "exited"
}
RunPcs == {"idle", "hash", "check", "ready", "done"}

VARIABLES
  disk,                 \* Complete manifest currently visible to fresh readers.
  durableDisk,          \* Last manifest guaranteed to survive a storage crash.
  pc,                   \* Durable-intent phase of each writer or spec revoker.
  source,               \* Which real approval path, or abstract revoke, was chosen.
  snapshot,             \* Manifest loaded after acquiring the writer lock.
  candidate,            \* Complete replacement prepared from that locked load.
  lockOwner,            \* Actor whose populated marker directory owns the lock.
  reportedApprovals,    \* Approval hashes whose caller observed success.
  reportedRevocations,  \* Hashes whose revocation caller observed success.
  ownerPidReused,       \* A live unrelated process now has an abandoned owner's PID.
  storageCrashUsed,     \* Bounds the finite abstraction to one durability loss.
  runPc,                \* Verification-to-execution phase of one trusted use.
  observedHash,         \* Hash of the asserted identity bytes that were checked.
  trustDecision,        \* Whether the observed bytes matched the manifest.
  badTrustedRun         \* Ghost flag: trusted execution used unapproved bytes.

vars ==
  <<disk, durableDisk, pc, source, snapshot, candidate, lockOwner,
    reportedApprovals, reportedRevocations, ownerPidReused, storageCrashUsed,
    runPc, observedHash, trustDecision, badTrustedRun>>

EmptyActorSets == [a \in Actors |-> {}]

Init ==
  /\ disk = {InitialHash}
  /\ durableDisk = {InitialHash}
  /\ pc = [a \in Actors |-> "idle"]
  /\ source = [a \in Actors |-> "none"]
  /\ snapshot = EmptyActorSets
  /\ candidate = EmptyActorSets
  /\ lockOwner = NoActor
  /\ reportedApprovals = {}
  /\ reportedRevocations = {}
  /\ ownerPidReused = FALSE
  /\ storageCrashUsed = FALSE
  /\ runPc = "idle"
  /\ observedHash = NoHash
  /\ trustDecision = FALSE
  /\ badTrustedRun = FALSE

(***************************************************************************)
(* Approval entry paths. Explicit approval and first use share the locked    *)
(* publication protocol but reach it in the pinned code's distinct order.   *)
(***************************************************************************)

BeginExplicitApproval(w) ==
  /\ w \in ExplicitApprovalWriters
  /\ pc[w] = "idle"
  /\ pc' = [pc EXCEPT ![w] = "hash-explicit"]
  /\ source' = [source EXCEPT ![w] = "explicit"]
  /\ UNCHANGED <<disk, durableDisk, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

HashExplicitApproval(w) ==
  /\ pc[w] = "hash-explicit"
  /\ pc' = [pc EXCEPT ![w] = "waiting"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

BeginFirstUseApproval(w) ==
  /\ w \in FirstUseWriters
  /\ pc[w] = "idle"
  /\ pc' = [pc EXCEPT ![w] = "hash-first-use"]
  /\ source' = [source EXCEPT ![w] = "first-use"]
  /\ UNCHANGED <<disk, durableDisk, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

HashFirstUseApproval(w) ==
  /\ pc[w] = "hash-first-use"
  /\ pc' = [pc EXCEPT ![w] = "consult"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

ConsultUnlockedManifest(w) ==
  /\ pc[w] = "consult"
  /\ pc' = [pc EXCEPT ![w] = "gated"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

CompleteGatedOperation(w) ==
  /\ pc[w] = "gated"
  /\ pc' = [pc EXCEPT ![w] = "waiting"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

(***************************************************************************)
(* No pinned runtime can begin this action. It is the required future        *)
(* revocation contract, isolated as a specification actor so the model does  *)
(* not invent a native, TypeScript, or WASM entry point.                     *)
(***************************************************************************)
BeginRevocation ==
  /\ EnableRevoker
  /\ pc[Revoker] = "idle"
  /\ InitialHash \in disk
  /\ pc' = [pc EXCEPT ![Revoker] = "waiting"]
  /\ source' = [source EXCEPT ![Revoker] = "revoke"]
  /\ UNCHANGED <<disk, durableDisk, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

(***************************************************************************)
(* Locked read-modify-publish. Atomic rename is represented by Publish's one *)
(* state change. Failed staging never changes disk or reports success. The   *)
(* passing protocol assumes WriteTemporary made the complete candidate bytes *)
(* durable before Publish makes the replacement directory entry durable.     *)
(***************************************************************************)

AcquireWriterLock(a) ==
  /\ pc[a] = "waiting"
  /\ (~SerializeWriters \/ lockOwner = NoActor)
  /\ pc' = [pc EXCEPT ![a] = "loaded"]
  /\ lockOwner' = IF SerializeWriters THEN a ELSE lockOwner
  /\ snapshot' = [snapshot EXCEPT ![a] = disk]
  /\ UNCHANGED <<disk, durableDisk, source, candidate, reportedApprovals,
       reportedRevocations, ownerPidReused, storageCrashUsed,
       runPc, observedHash, trustDecision, badTrustedRun>>

PrepareMutation(a) ==
  /\ pc[a] = "loaded"
  /\ candidate' =
       [candidate EXCEPT ![a] =
         IF source[a] = "revoke"
           THEN IF DedicatedRevocation
                  THEN snapshot[a] \ {InitialHash}
                  ELSE snapshot[a]
           ELSE snapshot[a] \cup {a}]
  /\ pc' = [pc EXCEPT ![a] = "prepared"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

WriteTemporary(a) ==
  /\ pc[a] = "prepared"
  /\ pc' = [pc EXCEPT ![a] = "staged"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

FailTemporaryWrite(a) ==
  /\ pc[a] = "prepared"
  /\ pc' = [pc EXCEPT ![a] = "failed"]
  /\ lockOwner' = IF lockOwner = a THEN NoActor ELSE lockOwner
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

Publish(a) ==
  /\ pc[a] = "staged"
  /\ disk' = candidate[a]
  /\ durableDisk' = IF DurablePublication THEN candidate[a] ELSE durableDisk
  /\ pc' = [pc EXCEPT ![a] = "published"]
  /\ UNCHANGED <<source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

(* Successful release removes or atomically retires the canonical lock path. *)
(* Cleanup of an owner-private retired path is outside mutual exclusion.     *)
ReleaseAfterPublish(a) ==
  /\ pc[a] = "published"
  /\ pc' = [pc EXCEPT ![a] = "report"]
  /\ lockOwner' = IF lockOwner = a THEN NoActor ELSE lockOwner
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

(* Pinned native and Node release cleanup both swallow an owner-marker       *)
(* deletion failure. The operation can therefore continue while its live    *)
(* process still appears to own the canonical lock. The passing protocol     *)
(* forbids release from completing in that state.                            *)
FailLockRelease(a) ==
  /\ ~ReliableLockRelease
  /\ pc[a] = "published"
  /\ lockOwner = a
  /\ pc' = [pc EXCEPT ![a] = "done"]
  /\ reportedApprovals' =
       IF source[a] = "revoke" THEN reportedApprovals
       ELSE reportedApprovals \cup {a}
  /\ reportedRevocations' =
       IF source[a] = "revoke"
         THEN reportedRevocations \cup {InitialHash}
         ELSE reportedRevocations
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

ReportSuccess(a) ==
  /\ pc[a] = "report"
  /\ pc' = [pc EXCEPT ![a] = "done"]
  /\ reportedApprovals' =
       IF source[a] = "revoke" THEN reportedApprovals
       ELSE reportedApprovals \cup {a}
  /\ reportedRevocations' =
       IF source[a] = "revoke"
         THEN reportedRevocations \cup {InitialHash}
         ELSE reportedRevocations
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       ownerPidReused, storageCrashUsed, runPc, observedHash,
       trustDecision, badTrustedRun>>

(***************************************************************************)
(* A storage crash may forget a rename that returned success but was never   *)
(* made durable. A normal I/O error before rename instead takes the explicit *)
(* FailTemporaryWrite path and cannot create a reported success.             *)
(***************************************************************************)
LoseUndurablePublication ==
  /\ ~DurablePublication
  /\ ~storageCrashUsed
  /\ (reportedApprovals # {} \/ reportedRevocations # {})
  /\ disk' = durableDisk
  /\ storageCrashUsed' = TRUE
  /\ UNCHANGED <<durableDisk, pc, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       runPc, observedHash, trustDecision, badTrustedRun>>

(***************************************************************************)
(* Abandoned-lock recovery. The marker contains PID and nonce, but current   *)
(* recovery asks only whether the PID exists. ExactOwnerIdentity represents  *)
(* adding a process incarnation (or an equivalent bounded fallback).         *)
(***************************************************************************)

CrashLockHolder(a) ==
  /\ lockOwner = a
  /\ pc[a] \in {"loaded", "prepared", "staged", "published"}
  /\ pc' = [pc EXCEPT ![a] = "crashed"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

(* A process that swallowed its release failure can exit normally after the  *)
(* caller observed success. Only then does PID-based recovery consider the   *)
(* retained marker abandoned.                                                *)
ExitWithRetainedLock(a) ==
  /\ ~ReliableLockRelease
  /\ lockOwner = a
  /\ pc[a] = "done"
  /\ pc' = [pc EXCEPT ![a] = "exited"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision,
       badTrustedRun>>

AbandonedOwner(a) == pc[a] \in {"crashed", "exited"}

ReuseAbandonedPid ==
  /\ lockOwner # NoActor
  /\ AbandonedOwner(lockOwner)
  /\ ~ownerPidReused
  /\ ownerPidReused' = TRUE
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, storageCrashUsed,
       runPc, observedHash, trustDecision, badTrustedRun>>

RecoverAbandonedLock ==
  /\ lockOwner # NoActor
  /\ AbandonedOwner(lockOwner)
  /\ \E a \in Actors : pc[a] = "waiting"
  /\ (ExactOwnerIdentity \/ ~ownerPidReused)
  /\ lockOwner' = NoActor
  /\ ownerPidReused' = FALSE
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       reportedApprovals, reportedRevocations, storageCrashUsed,
       runPc, observedHash, trustDecision, badTrustedRun>>

(***************************************************************************)
(* TypeScript checks the asserted caller and later spawns a distinct command. *)
(* ExecutionBoundLauncher is a future requirement, like Revoker: when true,  *)
(* the secret reaches only an execution target bound to the checked identity. *)
(***************************************************************************)

BeginTrustedUse ==
  /\ runPc = "idle"
  /\ runPc' = "hash"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, observedHash, trustDecision,
       badTrustedRun>>

HashForTrust ==
  /\ runPc = "hash"
  /\ observedHash' = AssertedCallerHash
  /\ runPc' = "check"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, trustDecision, badTrustedRun>>

CheckManifest ==
  /\ runPc = "check"
  /\ trustDecision' = (observedHash \in disk)
  /\ runPc' = IF observedHash \in disk THEN "ready" ELSE "done"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, observedHash, badTrustedRun>>

RunCommandWithSecret ==
  /\ runPc = "ready"
  /\ trustDecision
  /\ LET actualHash ==
           IF ExecutionBoundLauncher THEN observedHash ELSE SpawnedCommandHash
     IN badTrustedRun' = (badTrustedRun \/ ~(actualHash \in ApprovedByUser))
  /\ runPc' = "done"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, observedHash, trustDecision>>

Next ==
  \/ \E w \in Writers :
       \/ BeginExplicitApproval(w)
       \/ HashExplicitApproval(w)
       \/ BeginFirstUseApproval(w)
       \/ HashFirstUseApproval(w)
       \/ ConsultUnlockedManifest(w)
       \/ CompleteGatedOperation(w)
  \/ BeginRevocation
  \/ \E a \in Actors :
       \/ AcquireWriterLock(a)
       \/ PrepareMutation(a)
       \/ WriteTemporary(a)
       \/ FailTemporaryWrite(a)
       \/ Publish(a)
       \/ ReleaseAfterPublish(a)
       \/ FailLockRelease(a)
       \/ ReportSuccess(a)
       \/ CrashLockHolder(a)
       \/ ExitWithRetainedLock(a)
  \/ LoseUndurablePublication
  \/ ReuseAbandonedPid
  \/ RecoverAbandonedLock
  \/ BeginTrustedUse
  \/ HashForTrust
  \/ CheckManifest
  \/ RunCommandWithSecret

(* A recoverable abandoned marker is continuously removable while a later   *)
(* call waits. Weak fairness rules out scheduler stuttering as the reason it *)
(* stays. A live owner retained by failed release is not yet recoverable.    *)
Spec == Init /\ [][Next]_vars /\ WF_vars(RecoverAbandonedLock)

(***************************************************************************)
(* State-space and required properties.                                     *)
(***************************************************************************)

TypeOK ==
  /\ disk \subseteq Hashes
  /\ durableDisk \subseteq Hashes
  /\ pc \in [Actors -> Pcs]
  /\ source \in [Actors -> Sources]
  /\ snapshot \in [Actors -> SUBSET Hashes]
  /\ candidate \in [Actors -> SUBSET Hashes]
  /\ lockOwner \in Actors \cup {NoActor}
  /\ reportedApprovals \subseteq Writers
  /\ reportedRevocations \subseteq Hashes
  /\ ownerPidReused \in BOOLEAN
  /\ storageCrashUsed \in BOOLEAN
  /\ runPc \in RunPcs
  /\ observedHash \in Hashes \cup {NoHash}
  /\ trustDecision \in BOOLEAN
  /\ badTrustedRun \in BOOLEAN

(* P1: every execution admitted as trusted used bytes the user approved.     *)
ExactBytesTrusted == ~badTrustedRun

(* P2: no later non-conflicting writer, failed I/O, or crash can undo a      *)
(* reported change. Approvals and revocations target disjoint hashes here.   *)
SuccessfulChangesRemain ==
  /\ reportedApprovals \subseteq disk
  /\ reportedRevocations \cap disk = {}

ActiveLockHolder(a) == pc[a] \in {"loaded", "prepared", "staged", "published"}

(* P3 as a state invariant: a waiting later call faces either a holder that  *)
(* can still release or an abandoned marker that recovery can distinguish.   *)
NoStuck ==
  \A a \in Actors :
    pc[a] = "waiting" =>
      IF lockOwner = NoActor
        THEN TRUE
        ELSE \/ ActiveLockHolder(lockOwner)
             \/ /\ AbandonedOwner(lockOwner)
                /\ (ExactOwnerIdentity \/ ~ownerPidReused)

(* P3's temporal half: under the fairness above, an abandoned holder          *)
(* encountered by a later call is eventually removed rather than merely      *)
(* recoverable.                                                               *)
AbandonedHolderEventuallyCleared ==
  []( (lockOwner # NoActor
       /\ AbandonedOwner(lockOwner)
       /\ \E a \in Actors : pc[a] = "waiting")
      => <>(lockOwner = NoActor) )
=============================================================================
