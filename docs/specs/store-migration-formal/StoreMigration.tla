-------------------------- MODULE StoreMigration --------------------------
(***************************************************************************)
(* The native file store's in-place migration from unbound v1 envelopes to *)
(* v2 envelopes authenticated under their entry ids.                       *)
(*                                                                         *)
(* Each migration step that touches persistent state is a distinct action: *)
(* list, read, completed backup write, compare read, entry publication,     *)
(* verification read, restore publication, backup removal, and marker-path  *)
(* occupation. Backup and marker writes use HostPlatform.write_file, whose  *)
(* contract gives neither atomic publication nor crash durability. The      *)
(* model never counts an interrupted backup write as a completed backup.    *)
(*                                                                         *)
(* FixedProtocol is a proposed cross-process contract, not current code. It *)
(* serializes migrations and mutations, invalidates an entry's old backup   *)
(* before a mutation reports success, and makes a coordinated old writer    *)
(* publish v2 after the format marker appears. OldHonorsProtocol separates  *)
(* that required previous-release backport from a unilateral current fix.   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Ids, InitialIds, Migrators, MaxRuns, MaxCrashes,
  CurrentStoreIds, CurrentDeleteIds, OldStoreIds,
  AllowFailure, FixedProtocol, OldHonorsProtocol,
  CurrentStoreWindow, CurrentDeleteWindow, OldStoreWindow,
  ListOmitIds, StrictListing, AllowCleanupFailure,
  RerunRequiresDeletes, CrashWindow

NoId == "no-id"
None == [version |-> 0, owner |-> NoId, value |-> 0, token |-> "none"]
Damaged == [version |-> 0, owner |-> NoId, value |-> 0, token |-> "damaged"]
Deleted == 2

(***************************************************************************)
(* An entry records only security-relevant semantics. Token distinguishes   *)
(* separately published ciphertexts with the same plaintext, so a guarded  *)
(* restore can recognize the exact migration output it owns.               *)
(***************************************************************************)
Entry(version, owner, value, token) ==
  [version |-> version, owner |-> owner, value |-> value, token |-> token]

InitialEntry(id) == Entry(1, id, 0, "initial")
CurrentEntry(id) == Entry(2, id, 1, "current")
OldEntry(id) == Entry(1, id, 1, "old")

MigratedEntry(entry, migrator) ==
  IF (entry = None) \/ (entry.version = 2)
    THEN entry
    ELSE Entry(2, entry.owner, entry.value, migrator)

Tokens == {"none", "damaged", "initial", "current", "old"} \cup Migrators
Entries ==
  [version : {1, 2}, owner : Ids, value : {0, 1}, token : Tokens]
EntryOrNone ==
  [version : {0, 1, 2},
   owner : Ids \cup {NoId},
   value : {0, 1},
   token : Tokens]

Pair(id, value) == [id |-> id, value |-> value]

(***************************************************************************)
(* A v1 reader ignores the filename as authenticated data. A current reader *)
(* returns only v2 ciphertext authenticated under the requested id.         *)
(***************************************************************************)
OldReadable(entry) == (entry # None) /\ (entry.version = 1)
CurrentReadable(entry, id) ==
  (entry # None) /\ (entry.version = 2) /\ (entry.owner = id)

ReadableValues(entry, id) ==
  IF OldReadable(entry) \/ CurrentReadable(entry, id)
    THEN {entry.value}
    ELSE {}

Terminals == {"idle", "crashed", "failed", "succeeded"}
ActivePcs ==
  {"list", "read", "prepare", "backup", "write", "verify",
   "restore", "cleanup", "marker", "report", "fail"}
Pcs == Terminals \cup ActivePcs

VARIABLES
  disk, backup, marker, committed, everStored,
  pc, runs, crashes, listed, unread, captured,
  original, replacement, backupTodo, writeTodo, checked, written,
  verifyTodo, restoreTodo, cleanupTodo, failedOnce,
  lockOwner, currentStoresDone, currentDeletesDone, oldStoresDone,
  migrationSucceeded

vars ==
  <<disk, backup, marker, committed, everStored,
    pc, runs, crashes, listed, unread, captured,
    original, replacement, backupTodo, writeTodo, checked, written,
    verifyTodo, restoreTodo, cleanupTodo, failedOnce,
    lockOwner, currentStoresDone, currentDeletesDone, oldStoresDone,
    migrationSucceeded>>

EmptyEntries == [id \in Ids |-> None]
EmptySets == [m \in Migrators |-> {}]
EmptyEntryMaps == [m \in Migrators |-> EmptyEntries]

Init ==
  /\ disk = [id \in Ids |-> IF id \in InitialIds THEN InitialEntry(id) ELSE None]
  /\ backup = EmptyEntries
  /\ marker = FALSE
  /\ committed = [id \in Ids |-> IF id \in InitialIds THEN 0 ELSE Deleted]
  /\ everStored = {Pair(id, 0) : id \in InitialIds}
  /\ pc = [m \in Migrators |-> "idle"]
  /\ runs = [m \in Migrators |-> 0]
  /\ crashes = [m \in Migrators |-> 0]
  /\ listed = EmptySets
  /\ unread = EmptySets
  /\ captured = EmptySets
  /\ original = EmptyEntryMaps
  /\ replacement = EmptyEntryMaps
  /\ backupTodo = EmptySets
  /\ writeTodo = EmptySets
  /\ checked = EmptySets
  /\ written = EmptySets
  /\ verifyTodo = EmptySets
  /\ restoreTodo = EmptySets
  /\ cleanupTodo = EmptySets
  /\ failedOnce = [m \in Migrators |-> FALSE]
  /\ lockOwner = {}
  /\ currentStoresDone = {}
  /\ currentDeletesDone = {}
  /\ oldStoresDone = {}
  /\ migrationSucceeded = FALSE

(***************************************************************************)
(* A fixed run owns the store protocol until it reports, fails, or crashes. *)
(* Current code has no corresponding ownership state.                      *)
(***************************************************************************)
CanStart(m) ==
  /\ pc[m] \in Terminals
  /\ runs[m] < MaxRuns
  /\ ~FixedProtocol \/ lockOwner = {}
  /\ ~RerunRequiresDeletes \/ runs[m] = 0 \/
       CurrentDeleteIds \subseteq currentDeletesDone

Start(m) ==
  /\ CanStart(m)
  /\ pc' = [pc EXCEPT ![m] = "list"]
  /\ runs' = [runs EXCEPT ![m] = @ + 1]
  /\ listed' = [listed EXCEPT ![m] = {}]
  /\ unread' = [unread EXCEPT ![m] = {}]
  /\ captured' = [captured EXCEPT ![m] = {}]
  /\ original' = [original EXCEPT ![m] = EmptyEntries]
  /\ replacement' = [replacement EXCEPT ![m] = EmptyEntries]
  /\ backupTodo' = [backupTodo EXCEPT ![m] = {}]
  /\ writeTodo' = [writeTodo EXCEPT ![m] = {}]
  /\ checked' = [checked EXCEPT ![m] = {}]
  /\ written' = [written EXCEPT ![m] = {}]
  /\ verifyTodo' = [verifyTodo EXCEPT ![m] = {}]
  /\ restoreTodo' = [restoreTodo EXCEPT ![m] = {}]
  /\ cleanupTodo' = [cleanupTodo EXCEPT ![m] = {}]
  /\ failedOnce' = [failedOnce EXCEPT ![m] = FALSE]
  /\ lockOwner' = IF FixedProtocol THEN {m} ELSE lockOwner
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, crashes,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

(***************************************************************************)
(* list() fixes the names to visit. Current lists_legacy_entry semantics can *)
(* omit a v1 name after an entry read or classification error. StrictListing *)
(* is the smallest repair: fail traversal rather than treating an undecidable *)
(* legacy name as absent. A later read may still find a listed name absent.  *)
(***************************************************************************)
ListEntries(m) ==
  /\ pc[m] = "list"
  /\ LET present == {id \in Ids : disk[id] # None}
         omitted == {id \in ListOmitIds :
                       disk[id] # None /\ disk[id].version = 1}
     IN IF StrictListing /\ omitted # {}
          THEN /\ pc' = [pc EXCEPT ![m] = "fail"]
               /\ UNCHANGED <<listed, unread>>
          ELSE /\ listed' = [listed EXCEPT ![m] = present \ omitted]
               /\ unread' = [unread EXCEPT ![m] = present \ omitted]
               /\ pc' = [pc EXCEPT ![m] =
                    IF present \ omitted = {} THEN "report" ELSE "read"]
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         captured, original, replacement, backupTodo, writeTodo, checked,
         written, verifyTodo, restoreTodo, cleanupTodo, failedOnce,
         lockOwner, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

ReadOriginal(m, id) ==
  /\ pc[m] = "read"
  /\ id \in unread[m]
  /\ unread' = [unread EXCEPT ![m] = @ \ {id}]
  /\ IF disk[id] = None
       THEN UNCHANGED <<captured, original>>
       ELSE /\ captured' = [captured EXCEPT ![m] = @ \cup {id}]
            /\ original' = [original EXCEPT ![m][id] = disk[id]]
  /\ pc' = [pc EXCEPT ![m] =
       IF unread[m] \ {id} = {} THEN "prepare" ELSE "read"]
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, replacement, backupTodo, writeTodo, checked, written,
         verifyTodo, restoreTodo, cleanupTodo, failedOnce, lockOwner,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

Stale(m) == {id \in captured[m] : original[m][id].version = 1}

(***************************************************************************)
(* The implementation writes the marker immediately when no captured entry  *)
(* is stale. Otherwise it refuses stale data after a prior marker, or builds *)
(* replacements and starts copying every captured entry to the shared backup. *)
(***************************************************************************)
Prepare(m) ==
  /\ pc[m] = "prepare"
  /\ replacement' = [replacement EXCEPT ![m] =
       [id \in Ids |->
         IF id \in captured[m]
           THEN MigratedEntry(original[m][id], m)
           ELSE None]]
  /\ CASE captured[m] = {} ->
            /\ pc' = [pc EXCEPT ![m] = "report"]
            /\ UNCHANGED <<backupTodo, writeTodo>>
       [] Stale(m) = {} ->
            /\ pc' = [pc EXCEPT ![m] = "marker"]
            /\ UNCHANGED <<backupTodo, writeTodo>>
       [] marker ->
            /\ pc' = [pc EXCEPT ![m] = "fail"]
            /\ UNCHANGED <<backupTodo, writeTodo>>
       [] OTHER ->
            /\ pc' = [pc EXCEPT ![m] = "backup"]
            /\ backupTodo' = [backupTodo EXCEPT ![m] = captured[m]]
            /\ writeTodo' = [writeTodo EXCEPT ![m] = Stale(m)]
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, checked, written, verifyTodo,
         restoreTodo, cleanupTodo, failedOnce, lockOwner,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

BackupOne(m, id) ==
  /\ pc[m] = "backup"
  /\ id \in backupTodo[m]
  /\ backup' = [backup EXCEPT ![id] = original[m][id]]
  /\ backupTodo' = [backupTodo EXCEPT ![m] = @ \ {id}]
  /\ pc' = [pc EXCEPT ![m] =
       IF backupTodo[m] \ {id} = {} THEN "write" ELSE "backup"]
  /\ UNCHANGED
       <<disk, marker, committed, everStored, runs, crashes, listed, unread,
         captured, original, replacement, writeTodo, checked, written,
         verifyTodo, restoreTodo, cleanupTodo, failedOnce, lockOwner,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

(***************************************************************************)
(* A crash can interrupt HostPlatform.write_file before a complete backup is *)
(* published. Damaged is occupied but unusable; the live original is still  *)
(* untouched because every backup call precedes replacement writes.          *)
(***************************************************************************)
CrashDuringBackupWrite(m, id) ==
  /\ pc[m] = "backup"
  /\ id \in backupTodo[m]
  /\ crashes[m] < MaxCrashes
  /\ CrashWindow = "any"
  /\ backup' = [backup EXCEPT ![id] = Damaged]
  /\ crashes' = [crashes EXCEPT ![m] = @ + 1]
  /\ pc' = [pc EXCEPT ![m] = "crashed"]
  /\ lockOwner' = IF lockOwner = {m} THEN {} ELSE lockOwner
  /\ UNCHANGED
       <<disk, marker, committed, everStored, runs, listed, unread, captured,
         original, replacement, backupTodo, writeTodo, checked, written,
         verifyTodo, restoreTodo, cleanupTodo, failedOnce,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

(***************************************************************************)
(* The equality read and rename publication are intentionally separate. A   *)
(* successful mutation can occur after CheckOne and before PublishOne.       *)
(***************************************************************************)
CheckOne(m, id) ==
  /\ pc[m] = "write"
  /\ id \in writeTodo[m]
  /\ id \notin checked[m]
  /\ IF disk[id] = original[m][id]
       THEN /\ checked' = [checked EXCEPT ![m] = @ \cup {id}]
            /\ UNCHANGED <<pc, restoreTodo>>
       ELSE /\ pc' = [pc EXCEPT ![m] = "restore"]
            /\ restoreTodo' = [restoreTodo EXCEPT ![m] = written[m]]
            /\ UNCHANGED checked
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, written, verifyTodo, cleanupTodo, failedOnce, lockOwner,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

PublishOne(m, id) ==
  /\ pc[m] = "write"
  /\ id \in writeTodo[m] \cap checked[m]
  /\ disk' = [disk EXCEPT ![id] = replacement[m][id]]
  /\ writeTodo' = [writeTodo EXCEPT ![m] = @ \ {id}]
  /\ checked' = [checked EXCEPT ![m] = @ \ {id}]
  /\ written' = [written EXCEPT ![m] = @ \cup {id}]
  /\ IF writeTodo[m] \ {id} = {}
       THEN /\ pc' = [pc EXCEPT ![m] = "verify"]
            /\ verifyTodo' = [verifyTodo EXCEPT ![m] = captured[m]]
       ELSE /\ UNCHANGED <<pc, verifyTodo>>
  /\ UNCHANGED
       <<backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         restoreTodo, cleanupTodo, failedOnce, lockOwner,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

EntryVerifies(entry, id) == CurrentReadable(entry, id)

VerifyOne(m, id) ==
  /\ pc[m] = "verify"
  /\ id \in verifyTodo[m]
  /\ IF EntryVerifies(disk[id], id)
       THEN /\ verifyTodo' = [verifyTodo EXCEPT ![m] = @ \ {id}]
            /\ IF verifyTodo[m] \ {id} = {}
                 THEN /\ pc' = [pc EXCEPT ![m] = "cleanup"]
                      /\ cleanupTodo' = [cleanupTodo EXCEPT ![m] = captured[m]]
                 ELSE /\ UNCHANGED <<pc, cleanupTodo>>
            /\ UNCHANGED restoreTodo
       ELSE /\ pc' = [pc EXCEPT ![m] = "restore"]
            /\ restoreTodo' = [restoreTodo EXCEPT ![m] = written[m]]
            /\ UNCHANGED <<verifyTodo, cleanupTodo>>
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, failedOnce, lockOwner,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

(***************************************************************************)
(* An injected I/O or verification failure takes the same restore path as   *)
(* the implementation. One failure per run keeps the state space finite.    *)
(***************************************************************************)
InjectFailure(m) ==
  /\ AllowFailure
  /\ ~failedOnce[m]
  /\ pc[m] \in {"write", "verify"}
  /\ failedOnce' = [failedOnce EXCEPT ![m] = TRUE]
  /\ pc' = [pc EXCEPT ![m] = "restore"]
  /\ restoreTodo' = [restoreTodo EXCEPT ![m] = written[m]]
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, cleanupTodo, lockOwner,
         currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

(***************************************************************************)
(* Current restore republishes its snapshot unconditionally. The proposed   *)
(* protocol restores only while the exact ciphertext this run published is  *)
(* still present; a later mutation owns every other state.                   *)
(***************************************************************************)
RestoreOne(m, id) ==
  /\ pc[m] = "restore"
  /\ id \in restoreTodo[m]
  /\ IF FixedProtocol /\ disk[id] # replacement[m][id]
       THEN UNCHANGED disk
       ELSE disk' = [disk EXCEPT ![id] = original[m][id]]
  /\ restoreTodo' = [restoreTodo EXCEPT ![m] = @ \ {id}]
  /\ pc' = [pc EXCEPT ![m] =
       IF restoreTodo[m] \ {id} = {} THEN "fail" ELSE "restore"]
  /\ UNCHANGED
       <<backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, cleanupTodo, failedOnce,
         lockOwner, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

RestoreIoFailure(m, id) ==
  /\ AllowFailure
  /\ pc[m] = "restore"
  /\ id \in restoreTodo[m]
  /\ restoreTodo' = [restoreTodo EXCEPT ![m] = @ \ {id}]
  /\ pc' = [pc EXCEPT ![m] =
       IF restoreTodo[m] \ {id} = {} THEN "fail" ELSE "restore"]
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, cleanupTodo, failedOnce,
         lockOwner, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

CleanupOne(m, id) ==
  /\ pc[m] = "cleanup"
  /\ id \in cleanupTodo[m]
  /\ backup' = [backup EXCEPT ![id] = None]
  /\ cleanupTodo' = [cleanupTodo EXCEPT ![m] = @ \ {id}]
  /\ pc' = [pc EXCEPT ![m] =
       IF cleanupTodo[m] \ {id} = {} THEN "marker" ELSE "cleanup"]
  /\ UNCHANGED
       <<disk, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, restoreTodo, failedOnce,
         lockOwner, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

(***************************************************************************)
(* The implementation deliberately discards each backup unlink result. A    *)
(* failed unlink therefore advances the loop while leaving the file behind. *)
(***************************************************************************)
CleanupDeleteFailure(m, id) ==
  /\ AllowCleanupFailure
  /\ pc[m] = "cleanup"
  /\ id \in cleanupTodo[m]
  /\ cleanupTodo' = [cleanupTodo EXCEPT ![m] = @ \ {id}]
  /\ pc' = [pc EXCEPT ![m] =
       IF cleanupTodo[m] \ {id} = {} THEN "marker" ELSE "cleanup"]
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, restoreTodo, failedOnce,
         lockOwner, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

WriteMarker(m) ==
  /\ pc[m] = "marker"
  /\ marker' = TRUE
  /\ pc' = [pc EXCEPT ![m] = "report"]
  /\ UNCHANGED
       <<disk, backup, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, restoreTodo, cleanupTodo,
         failedOnce, lockOwner, currentStoresDone, currentDeletesDone,
         oldStoresDone, migrationSucceeded>>

(***************************************************************************)
(* marker records path occupation, not validated marker content. An          *)
(* interrupted non-contractually-atomic write may therefore leave it true.   *)
(***************************************************************************)
CrashDuringMarkerWrite(m) ==
  /\ pc[m] = "marker"
  /\ crashes[m] < MaxCrashes
  /\ CrashWindow = "any"
  /\ marker' = TRUE
  /\ crashes' = [crashes EXCEPT ![m] = @ + 1]
  /\ pc' = [pc EXCEPT ![m] = "crashed"]
  /\ lockOwner' = IF lockOwner = {m} THEN {} ELSE lockOwner
  /\ UNCHANGED
       <<disk, backup, committed, everStored, runs,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, restoreTodo, cleanupTodo,
         failedOnce, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

ReportSuccess(m) ==
  /\ pc[m] = "report"
  /\ pc' = [pc EXCEPT ![m] = "succeeded"]
  /\ migrationSucceeded' = TRUE
  /\ lockOwner' = IF lockOwner = {m} THEN {} ELSE lockOwner
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, restoreTodo, cleanupTodo,
         failedOnce, currentStoresDone, currentDeletesDone, oldStoresDone>>

FinishFailure(m) ==
  /\ \/ pc[m] = "fail"
     \/ pc[m] = "restore" /\ restoreTodo[m] = {}   \* nothing was published
  /\ pc' = [pc EXCEPT ![m] = "failed"]
  /\ lockOwner' = IF lockOwner = {m} THEN {} ELSE lockOwner
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs, crashes,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, restoreTodo, cleanupTodo,
         failedOnce, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

(***************************************************************************)
(* A process crash loses local progress and releases a process-owned lock.   *)
(* Completed persistent transitions remain available to a rerun; this is not *)
(* a power-loss or directory-fsync durability claim.                         *)
(***************************************************************************)
CrashAllowed(m) ==
  \/ CrashWindow = "any"
  \/ /\ CrashWindow = "between-cleanup"
     /\ pc[m] = "cleanup"
     /\ cleanupTodo[m] # {}
     /\ cleanupTodo[m] # captured[m]

Crash(m) ==
  /\ pc[m] \in ActivePcs
  /\ crashes[m] < MaxCrashes
  /\ CrashAllowed(m)
  /\ crashes' = [crashes EXCEPT ![m] = @ + 1]
  /\ pc' = [pc EXCEPT ![m] = "crashed"]
  /\ lockOwner' = IF lockOwner = {m} THEN {} ELSE lockOwner
  /\ UNCHANGED
       <<disk, backup, marker, committed, everStored, runs,
         listed, unread, captured, original, replacement, backupTodo,
         writeTodo, checked, written, verifyTodo, restoreTodo, cleanupTodo,
         failedOnce, currentStoresDone, currentDeletesDone, oldStoresDone,
         migrationSucceeded>>

ProtocolFree == ~FixedProtocol \/ lockOwner = {}

(***************************************************************************)
(* Successful mutations update the logical latest state at their return     *)
(* point. Under the proposed protocol, invalidating the same-id backup is    *)
(* also a prerequisite for success, so a retained snapshot cannot undo a    *)
(* later store or delete.                                                    *)
(***************************************************************************)
CurrentStoreWindowOpen ==
  CurrentStoreWindow = "any" \/
  (CurrentStoreWindow = "verify" /\ \E m \in Migrators : pc[m] = "verify")

CurrentDeleteWindowOpen ==
  \/ CurrentDeleteWindow = "any"
  \/ /\ CurrentDeleteWindow = "after-failure"
     /\ \E m \in Migrators : pc[m] = "failed"
  \/ /\ CurrentDeleteWindow = "after-crash"
     /\ \E m \in Migrators : pc[m] = "crashed"
  \/ /\ CurrentDeleteWindow = "after-success"
     /\ \E m \in Migrators : pc[m] = "succeeded"
  \/ /\ CurrentDeleteWindow = "after-run"
     /\ \E m \in Migrators : pc[m] \in {"crashed", "failed", "succeeded"}

CurrentStore(id) ==
  /\ id \in CurrentStoreIds \ currentStoresDone
  /\ ProtocolFree
  /\ CurrentStoreWindowOpen
  /\ disk' = [disk EXCEPT ![id] = CurrentEntry(id)]
  /\ backup' = IF FixedProtocol THEN [backup EXCEPT ![id] = None] ELSE backup
  /\ committed' = [committed EXCEPT ![id] = 1]
  /\ everStored' = everStored \cup {Pair(id, 1)}
  /\ currentStoresDone' = currentStoresDone \cup {id}
  /\ UNCHANGED
       <<marker, pc, runs, crashes, listed, unread, captured, original,
         replacement, backupTodo, writeTodo, checked, written, verifyTodo,
         restoreTodo, cleanupTodo, failedOnce, lockOwner, currentDeletesDone,
         oldStoresDone, migrationSucceeded>>

CurrentDelete(id) ==
  /\ id \in CurrentDeleteIds \ currentDeletesDone
  /\ ProtocolFree
  /\ CurrentDeleteWindowOpen
  /\ disk[id] # None
  /\ disk' = [disk EXCEPT ![id] = None]
  /\ backup' = IF FixedProtocol THEN [backup EXCEPT ![id] = None] ELSE backup
  /\ committed' = [committed EXCEPT ![id] = Deleted]
  /\ currentDeletesDone' = currentDeletesDone \cup {id}
  /\ UNCHANGED
       <<marker, everStored, pc, runs, crashes, listed, unread, captured,
         original, replacement, backupTodo, writeTodo, checked, written,
         verifyTodo, restoreTodo, cleanupTodo, failedOnce, lockOwner,
         currentStoresDone, oldStoresDone, migrationSucceeded>>

OldWindowOpen ==
  OldStoreWindow = "any" \/
  (OldStoreWindow = "report" /\ \E m \in Migrators : pc[m] = "report")

OldMayWrite ==
  /\ OldWindowOpen
  /\ ~FixedProtocol \/ ~OldHonorsProtocol \/ lockOwner = {}

OldStore(id) ==
  /\ id \in OldStoreIds \ oldStoresDone
  /\ OldMayWrite
  /\ LET coordinatedV2 == FixedProtocol /\ OldHonorsProtocol /\ marker
         entry == IF coordinatedV2 THEN CurrentEntry(id) ELSE OldEntry(id)
     IN disk' = [disk EXCEPT ![id] = entry]
  /\ backup' =
       IF FixedProtocol /\ OldHonorsProtocol
         THEN [backup EXCEPT ![id] = None]
         ELSE backup
  /\ committed' = [committed EXCEPT ![id] = 1]
  /\ everStored' = everStored \cup {Pair(id, 1)}
  /\ oldStoresDone' = oldStoresDone \cup {id}
  /\ UNCHANGED
       <<marker, pc, runs, crashes, listed, unread, captured, original,
         replacement, backupTodo, writeTodo, checked, written, verifyTodo,
         restoreTodo, cleanupTodo, failedOnce, lockOwner, currentStoresDone,
         currentDeletesDone, migrationSucceeded>>

MigrationStep(m) ==
  \/ Start(m)
  \/ ListEntries(m)
  \/ \E id \in Ids : ReadOriginal(m, id)
  \/ Prepare(m)
  \/ \E id \in Ids :
       \/ BackupOne(m, id)
       \/ CrashDuringBackupWrite(m, id)
  \/ \E id \in Ids : CheckOne(m, id) \/ PublishOne(m, id)
  \/ \E id \in Ids : VerifyOne(m, id)
  \/ InjectFailure(m)
  \/ \E id \in Ids : RestoreOne(m, id) \/ RestoreIoFailure(m, id)
  \/ \E id \in Ids : CleanupOne(m, id) \/ CleanupDeleteFailure(m, id)
  \/ WriteMarker(m)
  \/ CrashDuringMarkerWrite(m)
  \/ ReportSuccess(m)
  \/ FinishFailure(m)
  \/ Crash(m)

Next ==
  \/ \E m \in Migrators : MigrationStep(m)
  \/ \E id \in CurrentStoreIds : CurrentStore(id)
  \/ \E id \in CurrentDeleteIds : CurrentDelete(id)
  \/ \E id \in OldStoreIds : OldStore(id)

(* No execution is silently trapped: a state with no next step has every    *)
(* migration finished. TLC runs with -deadlock, so this is checked here.    *)
NoStuck ==
  (~ENABLED Next) => \A m \in Migrators : pc[m] \in {"succeeded", "failed", "crashed"}

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* P1: in every state, the latest value of every non-deleted secret remains  *)
(* in the live entry or a completed migration backup. Interrupted backup     *)
(* writes and write_file crash durability are deliberately not credited.     *)
(***************************************************************************)
Recoverable(id, value) ==
  \/ disk[id] # None /\ disk[id].owner = id /\ disk[id].value = value
  \/ backup[id] # None /\ backup[id].owner = id /\ backup[id].value = value

P1 ==
  \A id \in Ids :
    committed[id] = Deleted \/ Recoverable(id, committed[id])

(***************************************************************************)
(* P2: the live state always represents the latest successful mutation, and *)
(* a successful delete leaves no same-id migration backup that can revive it. *)
(***************************************************************************)
LatestIsLive(id) ==
  IF committed[id] = Deleted
    THEN disk[id] = None
    ELSE disk[id] # None /\
         disk[id].owner = id /\
         disk[id].value = committed[id]

DeletedHasNoBackup(id) ==
  committed[id] # Deleted \/ backup[id] = None

P2 ==
  /\ \A id \in Ids : LatestIsLive(id)
  /\ \A id \in Ids : DeletedHasNoBackup(id)

RerunSucceeded ==
  \E m \in Migrators : runs[m] > 1 /\ pc[m] = "succeeded"

(* Setup states are intentionally ignored by the cleanup-crash scenario so  *)
(* its counterexample reaches the later all-v2 rerun whose snapshot omits the *)
(* deleted id. Other configurations assert P2 continuously.                  *)
P2AfterRerun == ~RerunSucceeded \/ P2

(***************************************************************************)
(* P3: every value either generation of reader can return was stored under  *)
(* that id. Its explicit initial-state precondition is that each v1 file is  *)
(* named for the id under which its plaintext was stored. A v1 envelope      *)
(* cannot establish that fact; migration would bind swapped files to their   *)
(* filenames. v2 additionally requires its authenticated owner to match.     *)
(***************************************************************************)
P3 ==
  \A id \in Ids :
    \A value \in ReadableValues(disk[id], id) :
      Pair(id, value) \in everStored

(***************************************************************************)
(* P4: success establishes an all-v2 store, and subsequent successful writes *)
(* preserve that claim rather than reintroducing a v1 entry behind marker.   *)
(***************************************************************************)
AllCurrent ==
  \A id \in Ids : disk[id] = None \/ CurrentReadable(disk[id], id)

P4 == ~migrationSucceeded \/ AllCurrent

TypeOK ==
  /\ InitialIds \subseteq Ids
  /\ CurrentStoreIds \subseteq Ids
  /\ CurrentDeleteIds \subseteq Ids
  /\ OldStoreIds \subseteq Ids
  /\ ListOmitIds \subseteq Ids
  /\ StrictListing \in BOOLEAN
  /\ AllowCleanupFailure \in BOOLEAN
  /\ RerunRequiresDeletes \in BOOLEAN
  /\ CurrentStoreWindow \in {"any", "verify"}
  /\ CurrentDeleteWindow \in
       {"any", "after-failure", "after-crash", "after-success", "after-run"}
  /\ OldStoreWindow \in {"any", "report"}
  /\ CrashWindow \in {"any", "between-cleanup"}
  /\ disk \in [Ids -> EntryOrNone]
  /\ backup \in [Ids -> EntryOrNone]
  /\ marker \in BOOLEAN
  /\ committed \in [Ids -> {0, 1, Deleted}]
  /\ everStored \subseteq [id : Ids, value : {0, 1}]
  /\ pc \in [Migrators -> Pcs]
  /\ runs \in [Migrators -> 0..MaxRuns]
  /\ crashes \in [Migrators -> 0..MaxCrashes]
  /\ listed \in [Migrators -> SUBSET Ids]
  /\ unread \in [Migrators -> SUBSET Ids]
  /\ captured \in [Migrators -> SUBSET Ids]
  /\ original \in [Migrators -> [Ids -> EntryOrNone]]
  /\ replacement \in [Migrators -> [Ids -> EntryOrNone]]
  /\ backupTodo \in [Migrators -> SUBSET Ids]
  /\ writeTodo \in [Migrators -> SUBSET Ids]
  /\ checked \in [Migrators -> SUBSET Ids]
  /\ written \in [Migrators -> SUBSET Ids]
  /\ verifyTodo \in [Migrators -> SUBSET Ids]
  /\ restoreTodo \in [Migrators -> SUBSET Ids]
  /\ cleanupTodo \in [Migrators -> SUBSET Ids]
  /\ failedOnce \in [Migrators -> BOOLEAN]
  /\ lockOwner \subseteq Migrators
  /\ Cardinality(lockOwner) <= 1
  /\ currentStoresDone \subseteq CurrentStoreIds
  /\ currentDeletesDone \subseteq CurrentDeleteIds
  /\ oldStoresDone \subseteq OldStoreIds
  /\ migrationSucceeded \in BOOLEAN
=============================================================================
