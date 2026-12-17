----------------------------- MODULE EntryNames -----------------------------
(***************************************************************************)
(* The file store's two entry names for one id, in a directory that holds  *)
(* both secrets and signing identities.                                    *)
(*                                                                         *)
(*   enc  the established name, "<id>.enc"                                 *)
(*   sig  the signing-only name, "<id>.sig"                                *)
(*                                                                         *)
(* Secret deletion and secret storage classify what is at enc and then act *)
(* on the name in a later step.  Anything published in between is what     *)
(* gets removed or overwritten.                                            *)
(*                                                                         *)
(*   NewEnrollers   enrollers that always publish at sig                   *)
(*   OldEnrollers   enrollers that publish at enc when it is free          *)
(*   MoveAside      TRUE = delete moves enc aside, classifies the moved    *)
(*                  file, and puts a signing identity back                 *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS NewEnrollers, OldEnrollers, Deleters, Storers, MoveAside

Enrollers == NewEnrollers \cup OldEnrollers
None == "none"
Junk == "junk"      \* damaged bytes that no key authenticates
Secret == "secret"  \* an entry proven to be a secret

VARIABLES enc, sig, epc, target, dpc, seen, held, spc, enrolled

vars == <<enc, sig, epc, target, dpc, seen, held, spc, enrolled>>

Init ==
  /\ enc \in {None, Junk, Secret}
  /\ sig = None
  /\ epc = [e \in Enrollers |-> "select"]
  /\ target = [e \in Enrollers |-> None]
  /\ dpc = [d \in Deleters |-> "read"]
  /\ seen = [d \in Deleters |-> None]
  /\ held = [d \in Deleters |-> None]
  /\ spc = [s \in Storers |-> "select"]
  /\ enrolled = {}

(* Enrollment: choose a name, publish without replacing, check the other.  *)
Select(e) ==
  /\ epc[e] = "select"
  /\ IF sig = None /\ enc \in {None, Secret}
       THEN /\ epc' = [epc EXCEPT ![e] = "publish"]
            /\ target' = [target EXCEPT ![e] =
                 IF e \in OldEnrollers /\ enc = None THEN "enc" ELSE "sig"]
       ELSE /\ epc' = [epc EXCEPT ![e] = "done"]   \* refused
            /\ UNCHANGED target
  /\ UNCHANGED <<enc, sig, dpc, seen, held, spc, enrolled>>

Publish(e) ==
  /\ epc[e] = "publish"
  /\ IF target[e] = "enc" /\ enc = None
       THEN enc' = e /\ UNCHANGED sig /\ epc' = [epc EXCEPT ![e] = "recheck"]
       ELSE IF target[e] = "sig" /\ sig = None
         THEN sig' = e /\ UNCHANGED enc /\ epc' = [epc EXCEPT ![e] = "recheck"]
         ELSE UNCHANGED <<enc, sig>> /\ epc' = [epc EXCEPT ![e] = "done"]
  /\ UNCHANGED <<target, dpc, seen, held, spc, enrolled>>

Recheck(e) ==
  /\ epc[e] = "recheck"
  /\ LET other == IF target[e] = "enc" THEN sig # None ELSE enc \in Enrollers
     IN IF other
          THEN /\ IF target[e] = "enc"
                    THEN enc' = None /\ UNCHANGED sig
                    ELSE sig' = None /\ UNCHANGED enc
               /\ UNCHANGED enrolled
          ELSE /\ enrolled' = enrolled \cup {e}     \* success reported
               /\ UNCHANGED <<enc, sig>>
  /\ epc' = [epc EXCEPT ![e] = "done"]
  /\ UNCHANGED <<target, dpc, seen, held, spc>>

(* Secret deletion.                                                        *)
Read(d) ==
  /\ dpc[d] = "read"
  /\ seen' = [seen EXCEPT ![d] = enc]
  /\ dpc' = [dpc EXCEPT ![d] =
       IF enc = None \/ enc \in Enrollers THEN "done" ELSE "act"]
  /\ UNCHANGED <<enc, sig, epc, target, held, spc, enrolled>>

Act(d) ==
  /\ dpc[d] = "act"
  /\ enc' = None
  /\ IF MoveAside
       THEN held' = [held EXCEPT ![d] = enc] /\ dpc' = [dpc EXCEPT ![d] = "restore"]
       ELSE UNCHANGED held /\ dpc' = [dpc EXCEPT ![d] = "done"]
  /\ UNCHANGED <<sig, epc, target, seen, spc, enrolled>>

(* Put a moved signing identity back, without replacing anything.          *)
Restore(d) ==
  /\ dpc[d] = "restore"
  /\ IF held[d] \in Enrollers /\ enc = None
       THEN enc' = held[d] ELSE UNCHANGED enc
  /\ dpc' = [dpc EXCEPT ![d] = "done"]
  /\ UNCHANGED <<sig, epc, target, seen, held, spc, enrolled>>

(* Secret storage rewrites enc by rename when it holds a secret, and       *)
(* otherwise writes its own secret-only name, which is not modeled.        *)
StoreSelect(s) ==
  /\ spc[s] = "select"
  /\ spc' = [spc EXCEPT ![s] = IF enc = Secret THEN "publish" ELSE "done"]
  /\ UNCHANGED <<enc, sig, epc, target, dpc, seen, held, enrolled>>

StorePublish(s) ==
  /\ spc[s] = "publish"
  /\ enc' = Secret
  /\ spc' = [spc EXCEPT ![s] = "done"]
  /\ UNCHANGED <<sig, epc, target, dpc, seen, held, enrolled>>

Next ==
  \/ \E e \in Enrollers : Select(e) \/ Publish(e) \/ Recheck(e)
  \/ \E d \in Deleters : Read(d) \/ Act(d) \/ Restore(d)
  \/ \E s \in Storers : StoreSelect(s) \/ StorePublish(s)

Spec == Init /\ [][Next]_vars

(* An identity whose enrollment succeeded is always at one of its names.   *)
IdentityKept ==
  \A e \in enrolled :
    \/ enc = e \/ sig = e
    \/ \E d \in Deleters : dpc[d] = "restore" /\ held[d] = e   \* to be put back

OneIdentity == Cardinality(enrolled) <= 1
=============================================================================
