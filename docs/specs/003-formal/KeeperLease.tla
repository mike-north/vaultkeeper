---------------------------- MODULE KeeperLease ----------------------------
(***************************************************************************)
(* One lease, many concurrent attempts to use it.                          *)
(*                                                                         *)
(* A "use" is one redemption: the keeper reserves a unit of the lease's    *)
(* budget, asks the backend for the material, and then either releases the *)
(* material to the authorized sink or voids it.                            *)
(*                                                                         *)
(* The three BOOLEAN constants switch on design choices so that TLC can    *)
(* show which of them are load-bearing:                                    *)
(*                                                                         *)
(*   AtomicReserve     TRUE  = the budget check and the reservation are    *)
(*                             one step (one state owner, or a lock held   *)
(*                             across both).                               *)
(*                     FALSE = check, then reserve, as two steps (what     *)
(*                             independent processes do without a lock).   *)
(*   RecheckAtRelease  TRUE  = the release step re-reads the lease state.  *)
(*   RefundAfterReveal TRUE  = a delivery that fails after the backend     *)
(*                             yielded material gives the use back.        *)
(*                                                                         *)
(* The recommended design is (TRUE, TRUE, FALSE).                          *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Uses, Limit, AtomicReserve, RecheckAtRelease, RefundAfterReveal

VARIABLES
  lease,             \* "none" | "active" | "revoked" | "expired"
  reserved,          \* budget units reserved and not yet resolved
  spent,             \* budget units committed
  pc,                \* control state of each use
  revealed,          \* history: uses for which the backend yielded material
  releasedAfterEnd   \* history: uses released when the lease was not active

vars == <<lease, reserved, spent, pc, revealed, releasedAfterEnd>>

PcStates == {"idle", "checked", "reserved", "holding",
             "released", "refused", "voided", "crashed"}

TypeOK ==
  /\ lease \in {"none", "active", "revoked", "expired"}
  /\ reserved \in Nat
  /\ spent \in Nat
  /\ pc \in [Uses -> PcStates]
  /\ revealed \subseteq Uses
  /\ releasedAfterEnd \subseteq Uses

Init ==
  /\ lease = "none"
  /\ reserved = 0
  /\ spent = 0
  /\ pc = [u \in Uses |-> "idle"]
  /\ revealed = {}
  /\ releasedAfterEnd = {}

HasBudget == spent + reserved < Limit

(* The keeper issues the lease after a decision with phase "issue".        *)
Issue ==
  /\ lease = "none"
  /\ lease' = "active"
  /\ UNCHANGED <<reserved, spent, pc, revealed, releasedAfterEnd>>

(* Revocation and expiry are one-way.                                      *)
End(kind) ==
  /\ lease = "active"
  /\ lease' = kind
  /\ UNCHANGED <<reserved, spent, pc, revealed, releasedAfterEnd>>

(* Non-atomic variant only: the check, as its own step.                    *)
Check(u) ==
  /\ ~AtomicReserve
  /\ pc[u] = "idle"
  /\ lease = "active"
  /\ HasBudget
  /\ pc' = [pc EXCEPT ![u] = "checked"]
  /\ UNCHANGED <<lease, reserved, spent, revealed, releasedAfterEnd>>

Reserve(u) ==
  /\ IF AtomicReserve
       THEN pc[u] = "idle" /\ lease = "active" /\ HasBudget
       ELSE pc[u] = "checked"
  /\ reserved' = reserved + 1
  /\ pc' = [pc EXCEPT ![u] = "reserved"]
  /\ UNCHANGED <<lease, spent, revealed, releasedAfterEnd>>

(* Deny: the lease is not active, or its budget is used up.                *)
Refuse(u) ==
  /\ pc[u] = "idle"
  /\ ~(lease = "active" /\ HasBudget)
  /\ pc' = [pc EXCEPT ![u] = "refused"]
  /\ UNCHANGED <<lease, reserved, spent, revealed, releasedAfterEnd>>

(* The backend yields material.  From this step on the use is spent.       *)
BackendYields(u) ==
  /\ pc[u] = "reserved"
  /\ reserved' = reserved - 1
  /\ spent' = spent + 1
  /\ revealed' = revealed \cup {u}
  /\ pc' = [pc EXCEPT ![u] = "holding"]
  /\ UNCHANGED <<lease, releasedAfterEnd>>

(* The backend yields nothing (locked, declined touch, not found). Nothing *)
(* left the backend, so the reservation is returned.                       *)
BackendFails(u) ==
  /\ pc[u] = "reserved"
  /\ reserved' = reserved - 1
  /\ pc' = [pc EXCEPT ![u] = "refused"]
  /\ UNCHANGED <<lease, spent, revealed, releasedAfterEnd>>

(* The keeper dies between reserving and resolving.  The reservation is    *)
(* never returned: a crash can only cost budget, never create it.          *)
CrashWhileReserved(u) ==
  /\ pc[u] = "reserved"
  /\ pc' = [pc EXCEPT ![u] = "crashed"]
  /\ UNCHANGED <<lease, reserved, spent, revealed, releasedAfterEnd>>

(* Deliver the material to the authorized sink.                            *)
Release(u) ==
  /\ pc[u] = "holding"
  /\ RecheckAtRelease => lease = "active"
  /\ pc' = [pc EXCEPT ![u] = "released"]
  /\ releasedAfterEnd' =
       IF lease = "active" THEN releasedAfterEnd ELSE releasedAfterEnd \cup {u}
  /\ UNCHANGED <<lease, reserved, spent, revealed>>

(* The lease ended while the keeper held the material: zero it.            *)
Void(u) ==
  /\ pc[u] = "holding"
  /\ lease # "active"
  /\ pc' = [pc EXCEPT ![u] = "voided"]
  /\ UNCHANGED <<lease, reserved, spent, revealed, releasedAfterEnd>>

(* Delivery fails after the backend yielded (child would not start, the    *)
(* request errored, the keeper crashed while holding).                     *)
DeliveryFails(u) ==
  /\ pc[u] = "holding"
  /\ pc' = [pc EXCEPT ![u] = "voided"]
  /\ spent' = IF RefundAfterReveal THEN spent - 1 ELSE spent
  /\ UNCHANGED <<lease, reserved, revealed, releasedAfterEnd>>

Next ==
  \/ Issue
  \/ End("revoked")
  \/ End("expired")
  \/ \E u \in Uses :
       \/ Check(u) \/ Reserve(u) \/ Refuse(u)
       \/ BackendYields(u) \/ BackendFails(u) \/ CrashWhileReserved(u)
       \/ Release(u) \/ Void(u) \/ DeliveryFails(u)

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)

(* K1. The backend never yields material more often than the lease allows. *)
BudgetSafety == Cardinality(revealed) <= Limit

(* K2. Nothing is released under a lease that has been revoked or expired. *)
NoReleaseAfterEnd == releasedAfterEnd = {}

(* K3. Nothing is yielded or released without an issued lease.             *)
NoUseWithoutLease == lease = "none" => (revealed = {} /\ reserved = 0)

(* K4. A use that reached the backend is never handed back to "idle":      *)
(*     no use can be replayed.                                             *)
NoReplay == \A u \in revealed : pc[u] \in {"holding", "released", "voided"}
=============================================================================
