---------------------------- MODULE StoreKey ----------------------------
(***************************************************************************)
(* The two persistent master keys used by the file stores:                  *)
(*                                                                           *)
(*   file          <store>/.key seals secrets and TypeScript identities      *)
(*   signing       <config>/.keys.wrap seals native/WASM identities          *)
(*                                                                           *)
(* A KeyFile is a complete passphrase-wrapped key file whose wrapper opens   *)
(* with the retained store passphrase. BadKey and PartialKey do not open.    *)
(* A process that has no passphrase, or has the wrong one, refuses before it *)
(* creates, repairs, seals, or publishes anything; that refusal is an        *)
(* explicit environmental precondition rather than a key-state transition.  *)
(*                                                                           *)
(* Every persistent operation is separated from the next one. Atomic key    *)
(* and record publication changes a destination in one step. Deliberately    *)
(* unsafe variations expose PartialKey during raw creation or repair through *)
(* the default copying rename, because HostPlatform.write_file makes no      *)
(* atomicity promise. A crash or I/O failure may occur at every               *)
(* file-operation program counter.                                           *)
(*                                                                           *)
(* Private, randomly named publication stages are represented only while a  *)
(* repair attempt can rename one. An abandoned private name is unreachable  *)
(* by the key protocol and is harmless garbage; a later abstract stage may  *)
(* replace the stage slot without claiming that the old concrete file was   *)
(* removed. The named repair candidate remains explicit until it is either  *)
(* deleted or known to contain the active key.                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Processes,
  NativeProcesses, TypeScriptProcesses, WasmProcesses,
  SecretWriters, TypeScriptSigningWriters, NativeSigningWriters,
  InitialRecords, InitialMissingDomains, InitialMalformedDomains,
  RepairDomains, CreateMode,
  SharedRepairCandidate, RecheckActiveBeforeRepair,
  GuardRepairWithRecords, SupportsAtomicRename, RequireAtomicRepairRename,
  AllowCleanupFailure, RecoverStaleRepair,
  MaxCrashes, MaxIoFailures

VARIABLES
  active, repair, record,
  pc, held, candidate, sealed, stage,
  crashes, ioFailures,
  committed, deleted

Domains == {"file", "signing"}

NoKey == [state |-> "none", key |-> "no-key"]
BadKey == [state |-> "bad", key |-> "no-key"]
PartialKey == [state |-> "partial", key |-> "no-key"]
KeyFile(key) == [state |-> "valid", key |-> key]
KeyFiles == {NoKey, BadKey, PartialKey} \cup {KeyFile(p) : p \in Processes}

NoRecord ==
  [state |-> "none", domain |-> "none", key |-> "no-key", kind |-> "none"]
LiveRecord(domain, key, kind) ==
  [state |-> "live", domain |-> domain, key |-> key, kind |-> kind]
RecordKinds == {"secret", "typescript-signing", "native-signing"}
Records ==
  {NoRecord} \cup
  {LiveRecord(domain, key, kind) :
     domain \in Domains, key \in Processes, kind \in RecordKinds}

KeyWriters == SecretWriters \cup TypeScriptSigningWriters
AllWriters == KeyWriters \cup NativeSigningWriters

(***************************************************************************)
(* Writer membership fixes which real namespace and durable asset a process  *)
(* uses. Runtime membership is separately retained so a mixed configuration  *)
(* proves that native CLI/Rust, TypeScript, and WASM actors run together.     *)
(***************************************************************************)
DomainOf(p) == IF p \in NativeSigningWriters THEN "signing" ELSE "file"
KindOf(p) ==
  IF p \in SecretWriters THEN "secret"
  ELSE IF p \in TypeScriptSigningWriters THEN "typescript-signing"
  ELSE "native-signing"

(***************************************************************************)
(* InitialRecords makes preservation claims non-vacuous in variations whose *)
(* first-use writer must refuse. At most one initial record owns each domain.*)
(* Its key establishes the ordinary initial active key; the explicit missing *)
(* and malformed domain sets override that relation only for guard checks.    *)
(***************************************************************************)
HasInitialRecord(domain) ==
  \E p \in InitialRecords : DomainOf(p) = domain
InitialOwner(domain) ==
  CHOOSE p \in InitialRecords : DomainOf(p) = domain
InitialActive(domain) ==
  IF domain \in InitialMissingDomains
    THEN NoKey
    ELSE IF domain \in InitialMalformedDomains
      THEN BadKey
      ELSE IF HasInitialRecord(domain)
        THEN KeyFile(InitialOwner(domain))
        ELSE IF domain \in RepairDomains THEN BadKey ELSE NoKey
InitialRecord(p) ==
  IF p \in InitialRecords
    THEN LiveRecord(DomainOf(p), p, KindOf(p))
    ELSE NoRecord

IsValid(file) == file.state = "valid"
LiveInDomain(domain) ==
  \E p \in Processes : record[p].state = "live" /\ record[p].domain = domain

ActivePcs ==
  {"read", "scan-create", "scan-repair", "pre-create-read",
   "candidate-create", "publish-create", "finish-raw", "pre-repair-read",
   "candidate-repair", "publish-repair", "read-repair", "recheck",
   "stage-repair", "install-repair", "finish-copy-repair", "cleanup-repair",
   "cleanup-stale", "seal", "publish-record", "report", "succeeded",
   "retry", "crashed"}
IoPcs ==
  {"read", "scan-create", "scan-repair", "pre-create-read", "pre-repair-read",
   "publish-create", "finish-raw", "publish-repair", "read-repair", "recheck",
   "stage-repair", "install-repair", "finish-copy-repair", "cleanup-repair",
   "cleanup-stale", "publish-record"}
Pcs == ActivePcs \cup {"done"}

vars ==
  <<active, repair, record, pc, held, candidate, sealed, stage,
    crashes, ioFailures, committed, deleted>>

Init ==
  /\ active = [domain \in Domains |-> InitialActive(domain)]
  /\ repair = [domain \in Domains |-> NoKey]
  /\ record = [p \in Processes |-> InitialRecord(p)]
  /\ pc = [p \in Processes |-> IF p \in InitialRecords THEN "done" ELSE "read"]
  /\ held = [p \in Processes |-> "no-key"]
  /\ candidate = [p \in Processes |-> "no-key"]
  /\ sealed = [p \in Processes |-> "no-key"]
  /\ stage = [p \in Processes |-> NoKey]
  /\ crashes = [p \in Processes |-> 0]
  /\ ioFailures = [p \in Processes |-> 0]
  /\ committed = InitialRecords
  /\ deleted = {}

(***************************************************************************)
(* Read and unlock the active key. A complete wrapper yields its underlying  *)
(* key. Absence starts guarded creation; malformed or interrupted bytes      *)
(* start guarded repair. Wrong or missing passphrases are excluded by the    *)
(* stated precondition and in the implementation return BackendLocked.       *)
(***************************************************************************)
ReadActive(p) ==
  /\ pc[p] = "read"
  /\ LET domain == DomainOf(p)
     IN IF IsValid(active[domain])
          THEN /\ held' = [held EXCEPT ![p] = active[domain].key]
               /\ pc' = [pc EXCEPT ![p] =
                    IF RecoverStaleRepair /\
                       IsValid(repair[domain]) /\
                       repair[domain].key # active[domain].key
                      THEN "cleanup-stale"
                      ELSE "seal"]
          ELSE IF active[domain] = NoKey
            THEN /\ pc' = [pc EXCEPT ![p] = "scan-create"]
                 /\ UNCHANGED held
            ELSE /\ pc' = [pc EXCEPT ![p] = "scan-repair"]
                 /\ UNCHANGED held
  /\ UNCHANGED
       <<active, repair, record, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* The fixed recovery contract reconciles a named repair candidate that does *)
(* not match an already-valid active key. Current code returns the active key *)
(* immediately and never reaches this cleanup, so a crash after candidate    *)
(* publication can otherwise leave recognized repair state with no owner.    *)
(***************************************************************************)
CleanupStaleRepair(p) ==
  /\ pc[p] = "cleanup-stale"
  /\ LET domain == DomainOf(p)
     IN /\ IsValid(active[domain])
        /\ repair' =
             IF IsValid(repair[domain]) /\
                repair[domain].key # active[domain].key
               THEN [repair EXCEPT ![domain] = NoKey]
               ELSE repair
  /\ pc' = [pc EXCEPT ![p] = "seal"]
  /\ UNCHANGED
       <<active, record, held, candidate, sealed, stage, crashes, ioFailures,
         committed, deleted>>

(***************************************************************************)
(* Creation or repair may establish key material only when no persisted      *)
(* record already depends on the missing or malformed key. The scan fails    *)
(* closed: an unreadable location is never modeled as an empty store.         *)
(***************************************************************************)
ScanSealedRecords(p) ==
  /\ pc[p] \in {"scan-create", "scan-repair"}
  /\ LET domain == DomainOf(p)
     IN pc' = [pc EXCEPT ![p] =
          IF GuardRepairWithRecords /\ LiveInDomain(domain)
            THEN "done"
            ELSE IF pc[p] = "scan-create"
              THEN "pre-create-read"
              ELSE "pre-repair-read"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* Creation remembers that its first read found no key. After the empty     *)
(* record scan it adopts a raced valid key or creates at a still-absent     *)
(* path, but it does not reinterpret newly malformed bytes as repairable.    *)
(***************************************************************************)
ReadActiveBeforeCreate(p) ==
  /\ pc[p] = "pre-create-read"
  /\ LET domain == DomainOf(p)
     IN IF IsValid(active[domain])
          THEN /\ held' = [held EXCEPT ![p] = active[domain].key]
               /\ pc' = [pc EXCEPT ![p] = "seal"]
          ELSE IF active[domain] = NoKey
            THEN /\ pc' = [pc EXCEPT ![p] = "candidate-create"]
                 /\ UNCHANGED held
            ELSE /\ pc' = [pc EXCEPT ![p] = "done"]
                 /\ UNCHANGED held
  /\ UNCHANGED
       <<active, repair, record, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* The guarded helper calls the ordinary open helper after the record scan.  *)
(* That helper reads the active path again before generating or publishing a *)
(* repair candidate. A peer that completed repair during the scan therefore  *)
(* wins, and this process uses that key without starting another repair.      *)
(***************************************************************************)
ReadActiveBeforeRepair(p) ==
  /\ pc[p] = "pre-repair-read"
  /\ LET domain == DomainOf(p)
     IN IF IsValid(active[domain])
          THEN /\ held' = [held EXCEPT ![p] = active[domain].key]
               /\ pc' = [pc EXCEPT ![p] = "seal"]
          ELSE IF active[domain] = NoKey
            THEN /\ pc' = [pc EXCEPT ![p] = "candidate-create"]
                 /\ UNCHANGED held
            ELSE /\ pc' = [pc EXCEPT ![p] = "candidate-repair"]
                 /\ UNCHANGED held
  /\ UNCHANGED
       <<active, repair, record, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

ChooseCreateCandidate(p) ==
  /\ pc[p] = "candidate-create"
  /\ candidate' = [candidate EXCEPT ![p] = p]
  /\ pc' = [pc EXCEPT ![p] = "publish-create"]
  /\ UNCHANGED
       <<active, repair, record, held, sealed, stage, crashes, ioFailures,
         committed, deleted>>

(***************************************************************************)
(* Current creation publishes complete wrapped bytes without replacement. A *)
(* loser rereads and adopts the winner. This is the shared contract of the   *)
(* native host, the TypeScript publisher, and createNodeHost.                *)
(***************************************************************************)
PublishCreateAtomically(p) ==
  /\ pc[p] = "publish-create"
  /\ CreateMode = "atomic"
  /\ LET domain == DomainOf(p)
     IN IF active[domain] = NoKey
          THEN /\ active' = [active EXCEPT ![domain] = KeyFile(candidate[p])]
               /\ held' = [held EXCEPT ![p] = candidate[p]]
               /\ pc' = [pc EXCEPT ![p] = "seal"]
          ELSE /\ pc' = [pc EXCEPT ![p] = "read"]
               /\ UNCHANGED <<active, held>>
  /\ UNCHANGED
       <<repair, record, candidate, sealed, stage, crashes, ioFailures,
         committed, deleted>>

(***************************************************************************)
(* A host without create-if-absent support refuses first use. It does not    *)
(* fall back to write_file and therefore cannot report a successful record. *)
(***************************************************************************)
RefuseUnsupportedCreation(p) ==
  /\ pc[p] = "publish-create"
  /\ CreateMode = "unsupported"
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* Historical/unsafe creation through write_file exposes a partial active   *)
(* file, then overwrites the path. Another initializer can seal under the    *)
(* displaced key. These actions are not current product behavior.            *)
(***************************************************************************)
BeginRawCreate(p) ==
  /\ pc[p] = "publish-create"
  /\ CreateMode = "write-file"
  /\ LET domain == DomainOf(p)
     IN active' = [active EXCEPT ![domain] = PartialKey]
  /\ pc' = [pc EXCEPT ![p] = "finish-raw"]
  /\ UNCHANGED
       <<repair, record, held, candidate, sealed, stage, crashes, ioFailures,
         committed, deleted>>

FinishRawCreate(p) ==
  /\ pc[p] = "finish-raw"
  /\ CreateMode = "write-file"
  /\ LET domain == DomainOf(p)
     IN active' = [active EXCEPT ![domain] = KeyFile(candidate[p])]
  /\ held' = [held EXCEPT ![p] = candidate[p]]
  /\ pc' = [pc EXCEPT ![p] = "seal"]
  /\ UNCHANGED
       <<repair, record, candidate, sealed, stage, crashes, ioFailures,
         committed, deleted>>

ChooseRepairCandidate(p) ==
  /\ pc[p] = "candidate-repair"
  /\ SupportsAtomicRename \/ ~RequireAtomicRepairRename
  /\ IF SharedRepairCandidate
       THEN /\ pc' = [pc EXCEPT ![p] = "publish-repair"]
            /\ UNCHANGED candidate
       ELSE /\ candidate' = [candidate EXCEPT ![p] = p]
            /\ pc' = [pc EXCEPT ![p] = "recheck"]
  /\ UNCHANGED
       <<active, repair, record, held, sealed, stage, crashes, ioFailures,
         committed, deleted>>

(***************************************************************************)
(* A strengthened host contract can refuse repair before electing or        *)
(* publishing a candidate when replacement is not a genuine atomic rename.  *)
(* The implementation pinned by this model does not yet make this check.     *)
(***************************************************************************)
RefuseNonAtomicRepair(p) ==
  /\ pc[p] = "candidate-repair"
  /\ ~SupportsAtomicRename
  /\ RequireAtomicRepairRename
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* .k.r and .keys.wrap.r are atomic, no-replace elections. All repairers     *)
(* read the same winner before any one of them rewrites the active key.       *)
(***************************************************************************)
PublishRepairCandidate(p) ==
  /\ pc[p] = "publish-repair"
  /\ SharedRepairCandidate
  /\ LET domain == DomainOf(p)
     IN repair' =
          IF repair[domain] = NoKey
            THEN [repair EXCEPT ![domain] = KeyFile(p)]
            ELSE repair
  /\ pc' = [pc EXCEPT ![p] = "read-repair"]
  /\ UNCHANGED
       <<active, record, held, candidate, sealed, stage, crashes, ioFailures,
         committed, deleted>>

ReadRepairCandidate(p) ==
  /\ pc[p] = "read-repair"
  /\ LET domain == DomainOf(p)
     IN IF IsValid(repair[domain])
          THEN /\ candidate' = [candidate EXCEPT ![p] = repair[domain].key]
               /\ pc' = [pc EXCEPT ![p] = "recheck"]
          ELSE /\ pc' = [pc EXCEPT ![p] = "read"]
               /\ UNCHANGED candidate
  /\ UNCHANGED
       <<active, repair, record, held, sealed, stage, crashes, ioFailures,
         committed, deleted>>

(***************************************************************************)
(* Current repair rereads the active path after electing a candidate. If a   *)
(* peer already installed a complete key, this process adopts it instead of  *)
(* replacing it. The recheck is still required with a shared candidate: a    *)
(* lagging repairer can publish a fresh candidate after the winner removed   *)
(* the earlier one, so election and recheck form one safety contract.         *)
(***************************************************************************)
RecheckActive(p) ==
  /\ pc[p] = "recheck"
  /\ LET domain == DomainOf(p)
     IN IF RecheckActiveBeforeRepair /\ IsValid(active[domain])
          THEN /\ held' = [held EXCEPT ![p] = active[domain].key]
               /\ pc' = [pc EXCEPT ![p] = "cleanup-repair"]
          ELSE /\ pc' = [pc EXCEPT ![p] = "stage-repair"]
               /\ UNCHANGED held
  /\ UNCHANGED
       <<active, repair, record, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* Replacement is write-to-private-stage followed by rename. A genuinely    *)
(* atomic rename changes the active path in one step. The inherited host     *)
(* default instead copies through write_file, whose partial destination is   *)
(* visible as a separate state before the copy completes.                    *)
(***************************************************************************)
StageRepair(p) ==
  /\ pc[p] = "stage-repair"
  /\ candidate[p] \in Processes
  /\ stage' = [stage EXCEPT ![p] = KeyFile(candidate[p])]
  /\ pc' = [pc EXCEPT ![p] = "install-repair"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, crashes, ioFailures,
         committed, deleted>>

InstallRepairAtomically(p) ==
  /\ pc[p] = "install-repair"
  /\ SupportsAtomicRename
  /\ IsValid(stage[p])
  /\ LET domain == DomainOf(p)
     IN active' = [active EXCEPT ![domain] = stage[p]]
  /\ held' = [held EXCEPT ![p] = stage[p].key]
  /\ stage' = [stage EXCEPT ![p] = NoKey]
  /\ pc' = [pc EXCEPT ![p] = "cleanup-repair"]
  /\ UNCHANGED
       <<repair, record, candidate, sealed, crashes, ioFailures,
         committed, deleted>>

BeginCopyRepair(p) ==
  /\ pc[p] = "install-repair"
  /\ ~SupportsAtomicRename
  /\ ~RequireAtomicRepairRename
  /\ IsValid(stage[p])
  /\ LET domain == DomainOf(p)
     IN active' = [active EXCEPT ![domain] = PartialKey]
  /\ pc' = [pc EXCEPT ![p] = "finish-copy-repair"]
  /\ UNCHANGED
       <<repair, record, held, candidate, sealed, stage, crashes, ioFailures,
         committed, deleted>>

FinishCopyRepair(p) ==
  /\ pc[p] = "finish-copy-repair"
  /\ ~SupportsAtomicRename
  /\ ~RequireAtomicRepairRename
  /\ IsValid(stage[p])
  /\ LET domain == DomainOf(p)
     IN active' = [active EXCEPT ![domain] = stage[p]]
  /\ held' = [held EXCEPT ![p] = stage[p].key]
  /\ stage' = [stage EXCEPT ![p] = NoKey]
  /\ pc' = [pc EXCEPT ![p] = "cleanup-repair"]
  /\ UNCHANGED
       <<repair, record, candidate, sealed, crashes, ioFailures,
         committed, deleted>>

(***************************************************************************)
(* Repair-candidate cleanup is best effort in current code. If deletion     *)
(* fails, the named candidate equals the active key and is settled redundant *)
(* state, not an alternative key under which a future record may be sealed. *)
(***************************************************************************)
CleanupRepair(p) ==
  /\ pc[p] = "cleanup-repair"
  /\ LET domain == DomainOf(p)
     IN /\ IsValid(active[domain])
        /\ held[p] = active[domain].key
        /\ repair' \in
             IF AllowCleanupFailure /\ IsValid(repair[domain])
               THEN {repair, [repair EXCEPT ![domain] = NoKey]}
               ELSE {[repair EXCEPT ![domain] = NoKey]}
  /\ pc' = [pc EXCEPT ![p] = "seal"]
  /\ UNCHANGED
       <<active, record, held, candidate, sealed, stage, crashes, ioFailures,
         committed, deleted>>

(***************************************************************************)
(* Sealing is in-memory. Record publication is one atomic filesystem step.   *)
(* committed changes at publication, so a crash before the caller receives   *)
(* success still has to preserve the newly durable asset.                    *)
(***************************************************************************)
SealRecord(p) ==
  /\ pc[p] = "seal"
  /\ held[p] \in Processes
  /\ sealed' = [sealed EXCEPT ![p] = held[p]]
  /\ pc' = [pc EXCEPT ![p] = "publish-record"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, stage, crashes, ioFailures,
         committed, deleted>>

PublishRecord(p) ==
  /\ pc[p] = "publish-record"
  /\ sealed[p] \in Processes
  /\ record' = [record EXCEPT
       ![p] = LiveRecord(DomainOf(p), sealed[p], KindOf(p))]
  /\ committed' = committed \cup {p}
  /\ deleted' = deleted \ {p}
  /\ pc' = [pc EXCEPT ![p] = "report"]
  /\ UNCHANGED
       <<active, repair, held, candidate, sealed, stage, crashes, ioFailures>>

ReportSuccess(p) ==
  /\ pc[p] = "report"
  /\ pc' = [pc EXCEPT ![p] = "succeeded"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* Deletion removes this model's one published record. The readability claim *)
(* ends only after that persistent deletion completes, not when it starts.   *)
(***************************************************************************)
DeleteRecord(p) ==
  /\ pc[p] = "succeeded"
  /\ record[p].state = "live"
  /\ record' = [record EXCEPT ![p] = NoRecord]
  /\ deleted' = deleted \cup {p}
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED
       <<active, repair, held, candidate, sealed, stage, crashes, ioFailures,
         committed>>

Finish(p) ==
  /\ pc[p] = "succeeded"
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, stage, crashes,
         ioFailures, committed, deleted>>

(***************************************************************************)
(* A bounded process crash can occur between any two modeled operations. A  *)
(* restart forgets memory and rereads disk. Persistent active, repair, stage, *)
(* and record state remains.                                                  *)
(***************************************************************************)
Crash(p) ==
  /\ pc[p] \in ActivePcs \ {"crashed", "retry", "succeeded"}
  /\ crashes[p] < MaxCrashes
  /\ crashes' = [crashes EXCEPT ![p] = @ + 1]
  /\ pc' = [pc EXCEPT ![p] = "crashed"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, stage, ioFailures,
         committed, deleted>>

Restart(p) ==
  /\ pc[p] = "crashed"
  /\ pc' = [pc EXCEPT ![p] = "read"]
  /\ held' = [held EXCEPT ![p] = "no-key"]
  /\ candidate' = [candidate EXCEPT ![p] = "no-key"]
  /\ sealed' = [sealed EXCEPT ![p] = "no-key"]
  /\ UNCHANGED
       <<active, repair, record, stage, crashes, ioFailures, committed, deleted>>

(***************************************************************************)
(* A bounded I/O failure occurs before the named filesystem operation takes  *)
(* effect. At finish-raw the earlier write fragment is already persistent,   *)
(* accurately leaving PartialKey. A crash immediately after a completed op  *)
(* covers errors whose effect happened even though the caller did not learn  *)
(* the outcome. Retry, like a fresh process, starts with a disk read.          *)
(***************************************************************************)
IoFailure(p) ==
  /\ pc[p] \in IoPcs
  /\ ioFailures[p] < MaxIoFailures
  /\ ioFailures' = [ioFailures EXCEPT ![p] = @ + 1]
  /\ pc' = [pc EXCEPT ![p] = "retry"]
  /\ UNCHANGED
       <<active, repair, record, held, candidate, sealed, stage, crashes,
         committed, deleted>>

Retry(p) ==
  /\ pc[p] = "retry"
  /\ pc' = [pc EXCEPT ![p] = "read"]
  /\ held' = [held EXCEPT ![p] = "no-key"]
  /\ candidate' = [candidate EXCEPT ![p] = "no-key"]
  /\ sealed' = [sealed EXCEPT ![p] = "no-key"]
  /\ UNCHANGED
       <<active, repair, record, stage, crashes, ioFailures, committed, deleted>>

ProcessStep(p) ==
  \/ ReadActive(p)
  \/ ScanSealedRecords(p)
  \/ ReadActiveBeforeCreate(p)
  \/ ReadActiveBeforeRepair(p)
  \/ ChooseCreateCandidate(p)
  \/ PublishCreateAtomically(p)
  \/ RefuseUnsupportedCreation(p)
  \/ BeginRawCreate(p)
  \/ FinishRawCreate(p)
  \/ ChooseRepairCandidate(p)
  \/ RefuseNonAtomicRepair(p)
  \/ PublishRepairCandidate(p)
  \/ ReadRepairCandidate(p)
  \/ RecheckActive(p)
  \/ StageRepair(p)
  \/ InstallRepairAtomically(p)
  \/ BeginCopyRepair(p)
  \/ FinishCopyRepair(p)
  \/ CleanupRepair(p)
  \/ CleanupStaleRepair(p)
  \/ SealRecord(p)
  \/ PublishRecord(p)
  \/ ReportSuccess(p)
  \/ DeleteRecord(p)
  \/ Finish(p)
  \/ Crash(p)
  \/ Restart(p)
  \/ IoFailure(p)
  \/ Retry(p)

Next == \E p \in Processes : ProcessStep(p)

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* A state with no enabled protocol step has completed every attempted       *)
(* operation. A best-effort unlink may leave a named repair candidate that   *)
(* differs from an already-valid active key: that file is residue, not an     *)
(* unfinished operation. Writers return the active key, and a later repair   *)
(* cannot use the residue while a sealed record exists because the record    *)
(* scan fails closed. RecoverStaleRepair models an optional cleanup contract, *)
(* but current code does not need it in order to finish safely.               *)
(***************************************************************************)
NoStuck ==
  (~ENABLED Next) => \A p \in Processes : pc[p] = "done"

(***************************************************************************)
(* The required user property. Publication, not API acknowledgement, enters  *)
(* committed. Every committed asset remains present and decryptable by the   *)
(* active raw key until its persistent record has been deleted.               *)
(***************************************************************************)
Readable(p) ==
  /\ record[p].state = "live"
  /\ IsValid(active[record[p].domain])
  /\ active[record[p].domain].key = record[p].key

ReadableUntilDeleted ==
  \A p \in committed : p \in deleted \/ Readable(p)

(***************************************************************************)
(* Split-brain exclusion states the concurrency part separately: successful  *)
(* records in one key domain never depend on two different raw keys.          *)
(***************************************************************************)
OneKeyPerDomain ==
  \A p, q \in committed \ deleted :
    record[p].domain = record[q].domain => record[p].key = record[q].key

(***************************************************************************)
(* A host missing the required no-replace primitive must leave every key and *)
(* durable record exactly as it found them. This gives the refusal variation *)
(* a positive safety claim in addition to the absence of a new success.       *)
(***************************************************************************)
UnsupportedHostRefuses ==
  CreateMode # "unsupported" \/
    /\ active = [domain \in Domains |-> InitialActive(domain)]
    /\ record = [p \in Processes |-> InitialRecord(p)]
    /\ committed = InitialRecords

(***************************************************************************)
(* A missing or malformed initial key may already have dependent records.   *)
(* Refusal preserves that durable evidence exactly instead of replacing the *)
(* key or publishing a new record that would make abandonment look valid.   *)
(***************************************************************************)
BrokenInitialDomains == InitialMissingDomains \cup InitialMalformedDomains
BrokenDomainWriters ==
  {p \in Processes : DomainOf(p) \in BrokenInitialDomains}
BrokenKeyWithRecordsRefuses ==
  /\ \A domain \in BrokenInitialDomains :
       /\ active[domain] = InitialActive(domain)
       /\ repair[domain] = NoKey
  /\ \A p \in BrokenDomainWriters :
       /\ record[p] = InitialRecord(p)
       /\ stage[p] = NoKey
  /\ committed \cap BrokenDomainWriters =
       InitialRecords \cap BrokenDomainWriters
  /\ deleted \cap BrokenDomainWriters = {}

(***************************************************************************)
(* The proposed capability check leaves all durable state unchanged on a    *)
(* host whose rename operation is only the inherited copy implementation.   *)
(***************************************************************************)
NonAtomicRepairHostRefuses ==
  SupportsAtomicRename \/ ~RequireAtomicRepairRename \/
    /\ active = [domain \in Domains |-> InitialActive(domain)]
    /\ repair = [domain \in Domains |-> NoKey]
    /\ record = [p \in Processes |-> InitialRecord(p)]
    /\ stage = [p \in Processes |-> NoKey]
    /\ committed = InitialRecords
    /\ deleted = {}

TypeOK ==
  /\ Processes # {}
  /\ NativeProcesses \cup TypeScriptProcesses \cup WasmProcesses = Processes
  /\ NativeProcesses \cap TypeScriptProcesses = {}
  /\ NativeProcesses \cap WasmProcesses = {}
  /\ TypeScriptProcesses \cap WasmProcesses = {}
  /\ AllWriters = Processes
  /\ SecretWriters \cap TypeScriptSigningWriters = {}
  /\ KeyWriters \cap NativeSigningWriters = {}
  /\ TypeScriptSigningWriters \subseteq TypeScriptProcesses
  /\ NativeSigningWriters \subseteq NativeProcesses \cup WasmProcesses
  /\ InitialRecords \subseteq Processes
  /\ \A p, q \in InitialRecords :
       DomainOf(p) = DomainOf(q) => p = q
  /\ InitialMissingDomains \subseteq Domains
  /\ InitialMalformedDomains \subseteq Domains
  /\ InitialMissingDomains \cap InitialMalformedDomains = {}
  /\ BrokenInitialDomains \subseteq
       {DomainOf(p) : p \in InitialRecords}
  /\ RepairDomains \subseteq Domains
  /\ RepairDomains \cap BrokenInitialDomains = {}
  /\ CreateMode \in {"atomic", "write-file", "unsupported"}
  /\ SharedRepairCandidate \in BOOLEAN
  /\ RecheckActiveBeforeRepair \in BOOLEAN
  /\ GuardRepairWithRecords \in BOOLEAN
  /\ SupportsAtomicRename \in BOOLEAN
  /\ RequireAtomicRepairRename \in BOOLEAN
  /\ AllowCleanupFailure \in BOOLEAN
  /\ RecoverStaleRepair \in BOOLEAN
  /\ active \in [Domains -> KeyFiles]
  /\ repair \in [Domains -> KeyFiles]
  /\ record \in [Processes -> Records]
  /\ pc \in [Processes -> Pcs]
  /\ held \in [Processes -> Processes \cup {"no-key"}]
  /\ candidate \in [Processes -> Processes \cup {"no-key"}]
  /\ sealed \in [Processes -> Processes \cup {"no-key"}]
  /\ stage \in [Processes -> KeyFiles]
  /\ crashes \in [Processes -> 0..MaxCrashes]
  /\ ioFailures \in [Processes -> 0..MaxIoFailures]
  /\ committed \subseteq Processes
  /\ deleted \subseteq committed
===========================================================================
