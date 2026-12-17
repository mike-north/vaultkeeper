------------------------- MODULE TrustManifest -------------------------
(***************************************************************************)
(* The trust-manifest protocol shared by the native CLI, TypeScript library,*)
(* and WASM Node host. The manifest is a set of approved executable hashes; *)
(* namespaces and trust tiers are omitted because they do not change the     *)
(* publication, execution-binding, or abandoned-lock arguments checked here.*)
(*                                                                         *)
(* Writers follow the order at HEAD. An explicit approval hashes first, then *)
(* acquires the writer lock, reloads, merges, stages, atomically renames,     *)
(* releases, and reports success. A first-use approval hashes and consults   *)
(* the unlocked manifest, completes the gated operation, then acquires the   *)
(* lock and reclassifies against a fresh load before publishing.             *)
(*                                                                         *)
(* Revoker is a specification actor, not a HEAD runtime: HEAD has no trust   *)
(* revocation path. It makes the required revocation half of P2 executable   *)
(* and shows why a future revocation cannot use the current merge-only save  *)
(* helper. Every native, TypeScript, and WASM writer action is enabled only  *)
(* for a path that runtime can actually execute at HEAD.                     *)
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
  BindVerifiedBytes,
  SerializeWriters,
  DurablePublication,
  ExactOwnerIdentity,
  DedicatedRevocation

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

Sources == {"none", "explicit", "first-use", "revoke"}
Pcs == {
  "idle", "hash-explicit", "hash-first-use", "consult", "gated",
  "waiting", "loaded", "prepared", "staged", "published", "report",
  "done", "failed", "crashed"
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
  ownerPidReused,       \* A live unrelated process now has the crashed owner's PID.
  storageCrashUsed,     \* Bounds the finite abstraction to one durability loss.
  pathHash,             \* Bytes currently named by the executable path.
  runPc,                \* Verification-to-execution phase of one trusted use.
  observedHash,         \* Bytes hashed when the trust decision was made.
  trustDecision,        \* Whether the observed bytes matched the manifest.
  badTrustedRun         \* Ghost flag: trusted execution used unapproved bytes.

vars ==
  <<disk, durableDisk, pc, source, snapshot, candidate, lockOwner,
    reportedApprovals, reportedRevocations, ownerPidReused, storageCrashUsed,
    pathHash, runPc, observedHash, trustDecision, badTrustedRun>>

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
  /\ pathHash = InitialHash
  /\ runPc = "idle"
  /\ observedHash = NoHash
  /\ trustDecision = FALSE
  /\ badTrustedRun = FALSE

(***************************************************************************)
(* Approval entry paths. Explicit approval and first use share the locked    *)
(* publication protocol but reach it in the distinct order used at HEAD.    *)
(***************************************************************************)

BeginExplicitApproval(w) ==
  /\ w \in ExplicitApprovalWriters
  /\ pc[w] = "idle"
  /\ pc' = [pc EXCEPT ![w] = "hash-explicit"]
  /\ source' = [source EXCEPT ![w] = "explicit"]
  /\ UNCHANGED <<disk, durableDisk, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

HashExplicitApproval(w) ==
  /\ pc[w] = "hash-explicit"
  /\ pc' = [pc EXCEPT ![w] = "waiting"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

BeginFirstUseApproval(w) ==
  /\ w \in FirstUseWriters
  /\ pc[w] = "idle"
  /\ pc' = [pc EXCEPT ![w] = "hash-first-use"]
  /\ source' = [source EXCEPT ![w] = "first-use"]
  /\ UNCHANGED <<disk, durableDisk, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

HashFirstUseApproval(w) ==
  /\ pc[w] = "hash-first-use"
  /\ pc' = [pc EXCEPT ![w] = "consult"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

ConsultUnlockedManifest(w) ==
  /\ pc[w] = "consult"
  /\ pc' = [pc EXCEPT ![w] = "gated"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

CompleteGatedOperation(w) ==
  /\ pc[w] = "gated"
  /\ pc' = [pc EXCEPT ![w] = "waiting"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

(***************************************************************************)
(* No runtime at HEAD can begin this action. It is the required future       *)
(* revocation contract, isolated as a specification actor so the model does  *)
(* not invent a native, TypeScript, or WASM entry point.                     *)
(***************************************************************************)
BeginRevocation ==
  /\ pc[Revoker] = "idle"
  /\ InitialHash \in disk
  /\ pc' = [pc EXCEPT ![Revoker] = "waiting"]
  /\ source' = [source EXCEPT ![Revoker] = "revoke"]
  /\ UNCHANGED <<disk, durableDisk, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

(***************************************************************************)
(* Locked read-modify-publish. Atomic rename is represented by Publish's one *)
(* state change. Failed staging never changes disk or reports success.       *)
(***************************************************************************)

AcquireWriterLock(a) ==
  /\ pc[a] = "waiting"
  /\ (~SerializeWriters \/ lockOwner = NoActor)
  /\ pc' = [pc EXCEPT ![a] = "loaded"]
  /\ lockOwner' = IF SerializeWriters THEN a ELSE lockOwner
  /\ snapshot' = [snapshot EXCEPT ![a] = disk]
  /\ UNCHANGED <<disk, durableDisk, source, candidate, reportedApprovals,
       reportedRevocations, ownerPidReused, storageCrashUsed, pathHash,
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
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

WriteTemporary(a) ==
  /\ pc[a] = "prepared"
  /\ pc' = [pc EXCEPT ![a] = "staged"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

FailTemporaryWrite(a) ==
  /\ pc[a] = "prepared"
  /\ pc' = [pc EXCEPT ![a] = "failed"]
  /\ lockOwner' = IF lockOwner = a THEN NoActor ELSE lockOwner
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

Publish(a) ==
  /\ pc[a] = "staged"
  /\ LET replacement ==
           IF source[a] = "revoke" /\ DedicatedRevocation
             THEN disk \ {InitialHash}
             ELSE candidate[a]
     IN /\ disk' = replacement
        /\ durableDisk' = IF DurablePublication THEN replacement ELSE durableDisk
  /\ pc' = [pc EXCEPT ![a] = "published"]
  /\ UNCHANGED <<source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

ReleaseAfterPublish(a) ==
  /\ pc[a] = "published"
  /\ pc' = [pc EXCEPT ![a] = "report"]
  /\ lockOwner' = IF lockOwner = a THEN NoActor ELSE lockOwner
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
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
       ownerPidReused, storageCrashUsed, pathHash, runPc, observedHash,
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
       reportedApprovals, reportedRevocations, ownerPidReused, pathHash,
       runPc, observedHash, trustDecision, badTrustedRun>>

(***************************************************************************)
(* Crash recovery. The marker contains PID and nonce, but current recovery   *)
(* asks only whether the PID exists. ExactOwnerIdentity represents adding a  *)
(* process incarnation (or an equivalent bounded fallback) to that decision. *)
(***************************************************************************)

CrashLockHolder(a) ==
  /\ lockOwner = a
  /\ pc[a] \in {"loaded", "prepared", "staged", "published"}
  /\ pc' = [pc EXCEPT ![a] = "crashed"]
  /\ UNCHANGED <<disk, durableDisk, source, snapshot, candidate, lockOwner,
       reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, runPc, observedHash, trustDecision,
       badTrustedRun>>

ReuseCrashedPid ==
  /\ lockOwner # NoActor
  /\ pc[lockOwner] = "crashed"
  /\ ~ownerPidReused
  /\ ownerPidReused' = TRUE
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, storageCrashUsed,
       pathHash, runPc, observedHash, trustDecision, badTrustedRun>>

RecoverCrashedLock ==
  /\ lockOwner # NoActor
  /\ pc[lockOwner] = "crashed"
  /\ \E a \in Actors : pc[a] = "waiting"
  /\ (ExactOwnerIdentity \/ ~ownerPidReused)
  /\ lockOwner' = NoActor
  /\ ownerPidReused' = FALSE
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       reportedApprovals, reportedRevocations, storageCrashUsed, pathHash,
       runPc, observedHash, trustDecision, badTrustedRun>>

(***************************************************************************)
(* Trust verification and later execution. BindVerifiedBytes means the file *)
(* object whose bytes were hashed is the object executed. With only a path,  *)
(* replacement or an unverified --caller/command split can change the bytes. *)
(***************************************************************************)

BeginTrustedUse ==
  /\ runPc = "idle"
  /\ runPc' = "hash"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, observedHash, trustDecision,
       badTrustedRun>>

HashForTrust ==
  /\ runPc = "hash"
  /\ observedHash' = pathHash
  /\ runPc' = "check"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, trustDecision, badTrustedRun>>

CheckManifest ==
  /\ runPc = "check"
  /\ trustDecision' = (observedHash \in disk)
  /\ runPc' = IF observedHash \in disk THEN "ready" ELSE "done"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, observedHash, badTrustedRun>>

ReplaceExecutableAfterCheck ==
  /\ runPc = "ready"
  /\ pathHash # ChangedHash
  /\ pathHash' = ChangedHash
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, runPc, observedHash, trustDecision, badTrustedRun>>

RunTrustedExecutable ==
  /\ runPc = "ready"
  /\ trustDecision
  /\ LET actualHash == IF BindVerifiedBytes THEN observedHash ELSE pathHash
     IN badTrustedRun' = (badTrustedRun \/ ~(actualHash \in ApprovedByUser))
  /\ runPc' = "done"
  /\ UNCHANGED <<disk, durableDisk, pc, source, snapshot, candidate,
       lockOwner, reportedApprovals, reportedRevocations, ownerPidReused,
       storageCrashUsed, pathHash, observedHash, trustDecision>>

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
       \/ ReportSuccess(a)
       \/ CrashLockHolder(a)
  \/ LoseUndurablePublication
  \/ ReuseCrashedPid
  \/ RecoverCrashedLock
  \/ BeginTrustedUse
  \/ HashForTrust
  \/ CheckManifest
  \/ ReplaceExecutableAfterCheck
  \/ RunTrustedExecutable

(* A recoverable crashed marker is continuously removable while a later call *)
(* waits. Weak fairness rules out scheduler stuttering as the reason it stays. *)
Spec == Init /\ [][Next]_vars /\ WF_vars(RecoverCrashedLock)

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
  /\ pathHash \in Hashes
  /\ runPc \in RunPcs
  /\ observedHash \in Hashes \cup {NoHash}
  /\ trustDecision \in BOOLEAN
  /\ badTrustedRun \in BOOLEAN

(* P1: every execution admitted as trusted used bytes the user approved.     *)
ExactBytesTrusted == ~badTrustedRun

(* P2: no later writer, failed I/O, or crash can undo a reported change.     *)
SuccessfulChangesRemain ==
  /\ reportedApprovals \subseteq disk
  /\ reportedRevocations \cap disk = {}

(* P3 as a state invariant: a waiting later call never faces a crashed       *)
(* marker that the protocol can mistake permanently for a live owner.        *)
NoStuck ==
  \A a \in Actors :
    pc[a] = "waiting" =>
      IF lockOwner = NoActor
        THEN TRUE
        ELSE \/ pc[lockOwner] # "crashed"
             \/ ExactOwnerIdentity
             \/ ~ownerPidReused

(* P3's temporal half: under the fairness above, a crashed holder encountered *)
(* by a later call is eventually removed rather than merely recoverable.      *)
CrashedHolderEventuallyCleared ==
  []( (lockOwner # NoActor
       /\ pc[lockOwner] = "crashed"
       /\ \E a \in Actors : pc[a] = "waiting")
      => <>(lockOwner = NoActor) )
=============================================================================
