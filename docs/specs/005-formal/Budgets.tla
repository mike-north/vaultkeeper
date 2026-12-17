------------------------------- MODULE Budgets -------------------------------
(* Metered accounting for one signed issuer budget with two local children
 * and one child served by an independent keeper. Authority and token
 * identity are fixed. Provider usage and discarded call state remain in
 * the model as evidence for the invariants, outside the admission ledger. *)
EXTENDS Integers, FiniteSets

(* InputError bounds input underestimation per dispatch. BrokenRule selects
 * one weakened protocol rule for the counterexample configurations. *)
CONSTANTS InputError, BrokenRule
ASSUME InputError \in Nat

(* The local keeper meters a1 and b under sibling children and a2 under the
 * issuer itself. The remote keeper can fund r only from its issued share. *)
Calls == {"a1", "a2", "b", "r"}
Links == {"issuer", "a", "b", "remote"}
Keepers == {"local", "remote"}
Leaf(c) == CASE c = "a1" -> "a"
             [] c = "a2" -> "issuer"
             [] c = "b" -> "b"
             [] c = "r" -> "remote"
Home(l) == IF l = "remote" THEN "remote" ELSE "local"
Keeper(c) == Home(Leaf(c))

Share == 2
Limit == [l \in Links |-> CASE l = "issuer" -> 6
                               [] l = "remote" -> Share
                               [] OTHER -> 4]
Slots == [k \in Keepers |-> IF k = "local" THEN 2 ELSE 1]
Estimate == 1
RequestedCap(c) == CASE c = "a1" -> 1
                      [] c = "a2" -> 0
                      [] OTHER -> 3

(* The remote child is represented at the issuer by its entire share.
 * Its calls consume its own balance and never debit the issuer again. *)
Chain(c) == IF Keeper(c) = "remote"
            THEN {"remote"}
            ELSE {Leaf(c), "issuer"}
ChargedLinks(c) == IF BrokenRule = "leaf-only" THEN {Leaf(c)} ELSE Chain(c)

VARIABLES
  phase,       \* Call lifecycle, including proof-only terminal outcomes.
  quote,       \* Input estimate plus clamped cap, fixed once reserved.
  actual,      \* Provider's eventual usage, hidden until a report.
  ledger,      \* Durable per-call debit, indexed by stable call and chain.
  issued,      \* Whether the remote child has received its fixed share.
  setAside,    \* Durable debit of the share against the issuer.
  readable,    \* A missing or unreadable expected ledger disables its keeper.
  badAdmission, \* Evidence of a reservation beyond a link's true balance.
  refilled     \* Evidence of headroom restored by a restart.

vars == <<phase, quote, actual, ledger, issued, setAside, readable,
          badAdmission, refilled>>

(* A reserved slot includes the window before dispatch. An unknown outcome
 * can still incur provider usage after the keeper loses the call. *)
Held == {c \in Calls : phase[c] \in {"reserved", "in-flight"}}
InFlight == {c \in Calls : phase[c] = "in-flight"}
Unknown == {c \in Calls : phase[c] \in {"missing", "lost"}}
ReservedPhases == {"reserved", "in-flight", "reported", "missing", "lost", "cancelled"}
Phases == ReservedPhases \cup {"idle", "checked"}

(* All debit and exposure sums range over call identities, so equal charges
 * from separate calls each contribute their full amount. *)
RECURSIVE SumCalls(_, _)
SumCalls(calls, units) ==
  IF calls = {} THEN 0
  ELSE LET c == CHOOSE id \in calls : TRUE
       IN units[c] + SumCalls(calls \ {c}, units)

Min(a, b) == IF a <= b THEN a ELSE b
Max(a, b) == IF a >= b THEN a ELSE b

(* The available amount uses the keeper's ledger, including durable holds.
 * An active hold also constrains concurrent admissions in the late-write
 * variant, even while that variant has yet to put it on disk. *)
HoldOrDebit(c) == IF c \in Held THEN quote[c] ELSE ledger[c]
Footprint(l) ==
  (IF l = "issuer" THEN setAside ELSE 0)
  + SumCalls({c \in Calls : l \in ChargedLinks(c)}, [c \in Calls |-> HoldOrDebit(c)])
Remaining(l) == Limit[l] - Footprint(l)

(* Booked exposure reassesses the protocol from the observed call outcomes
 * and signed chain. It is independent of the ledger used to admit calls.
 * Missing reports and lost calls retain the full quote, including holds
 * abandoned before dispatch as a conservative recovery rule. *)
BookedCall(c) ==
  CASE phase[c] = "reported" -> actual[c]
    [] phase[c] \in ReservedPhases -> quote[c]
    [] OTHER -> 0
LocalCallsAt(l) == {c \in Calls : l \in Chain(c)}
ShareExposure(l) == IF l = "issuer" /\ issued THEN Share ELSE 0
Booked(l) == ShareExposure(l) + SumCalls(LocalCallsAt(l), [c \in Calls |-> BookedCall(c)])

TypeOK ==
  /\ phase \in [Calls -> Phases]
  /\ quote \in [Calls -> Nat]
  /\ actual \in [Calls -> Nat]
  /\ ledger \in [Calls -> Nat]
  /\ issued \in BOOLEAN
  /\ setAside \in {0, Share}
  /\ readable \in [Keepers -> BOOLEAN]
  /\ badAdmission \in BOOLEAN
  /\ refilled \in BOOLEAN

Init ==
  /\ phase = [c \in Calls |-> "idle"]
  /\ quote = [c \in Calls |-> 0]
  /\ actual = [c \in Calls |-> 0]
  /\ ledger = [c \in Calls |-> 0]
  /\ issued = FALSE
  /\ setAside = 0
  /\ readable = [k \in Keepers |-> TRUE]
  /\ badAdmission = FALSE
  /\ refilled = FALSE

(* Issuance and its on-disk carve-out are one transition. A remote keeper
 * with an issued share can operate without reading the parent's record. *)
IssueShare ==
  /\ ~issued
  /\ readable["local"]
  /\ Remaining("issuer") >= Share
  /\ issued' = TRUE
  /\ setAside' = IF BrokenRule = "unfunded-share" THEN 0 ELSE Share
  /\ UNCHANGED <<phase, quote, actual, ledger, readable, badAdmission, refilled>>

(* The smallest balance on the charged chain controls the cap. A call is
 * refused if that balance cannot cover even the estimated input. *)
Room(c) == LET balances == {Remaining(l) : l \in ChargedLinks(c)}
           IN CHOOSE b \in balances : \A other \in balances : b <= other
CanQuote(c) == Room(c) >= Estimate
QuotedAmount(c) == Min(Estimate + RequestedCap(c), Room(c))
EnabledKeeper(c) == readable[Keeper(c)] /\ (Keeper(c) = "remote" => issued)

(* Only the non-atomic variant carries a quote across a scheduling gap.
 * A second request can check against the same headroom in that gap. *)
Check(c) ==
  /\ BrokenRule = "nonatomic"
  /\ phase[c] = "idle"
  /\ EnabledKeeper(c)
  /\ CanQuote(c)
  /\ phase' = [phase EXCEPT ![c] = "checked"]
  /\ quote' = [quote EXCEPT ![c] = QuotedAmount(c)]
  /\ UNCHANGED <<actual, ledger, issued, setAside, readable, badAdmission, refilled>>

(* In the passing protocol, authorization and all reservation debits
 * commit together. This commit must survive a crash before dispatch. *)
Reserve(c) ==
  /\ EnabledKeeper(c)
  /\ Cardinality({d \in Held : Keeper(d) = Keeper(c)}) < Slots[Keeper(c)]
  /\ IF BrokenRule = "nonatomic"
     THEN phase[c] = "checked"
     ELSE phase[c] = "idle" /\ CanQuote(c)
  /\ LET amount == IF BrokenRule = "nonatomic" THEN quote[c] ELSE QuotedAmount(c)
     IN /\ phase' = [phase EXCEPT ![c] = "reserved"]
        /\ quote' = [quote EXCEPT ![c] = amount]
        /\ ledger' = IF BrokenRule = "late-durability" THEN ledger
                     ELSE [ledger EXCEPT ![c] = amount]
        /\ badAdmission' =
             (badAdmission \/ (\E l \in Chain(c) : Booked(l) + amount > Limit[l]))
  /\ UNCHANGED <<actual, issued, setAside, readable, refilled>>

(* Dispatch is the first externally consequential step. The provider may
 * use less input and output than reserved. Actual input can also exceed
 * the estimate by at most InputError. The provider honors the output cap. *)
Dispatch(c) ==
  /\ phase[c] = "reserved"
  /\ EnabledKeeper(c)
  /\ \E input \in 0..(Estimate + InputError), output \in 0..(quote[c] - Estimate) :
       actual' = [actual EXCEPT ![c] = input + output]
  /\ phase' = [phase EXCEPT ![c] = "in-flight"]
  /\ UNCHANGED <<quote, ledger, issued, setAside, readable, badAdmission, refilled>>

(* The late-durability variant can miss this write if it crashes after
 * dispatch. The passing protocol has already made the write by then. *)
PersistLate(c) ==
  /\ BrokenRule = "late-durability"
  /\ c \in InFlight
  /\ EnabledKeeper(c)
  /\ ledger[c] = 0
  /\ ledger' = [ledger EXCEPT ![c] = quote[c]]
  /\ UNCHANGED <<phase, quote, actual, issued, setAside, readable, badAdmission, refilled>>

(* Settlement replaces the hold with the final debit in one durable step.
 * A trusted report can increase the debit. Without one the hold becomes
 * the debit, since the provider could have used the entire reservation. *)
Settle(c, reported) ==
  /\ c \in InFlight
  /\ EnabledKeeper(c)
  /\ phase' = [phase EXCEPT ![c] = IF reported THEN "reported" ELSE "missing"]
  /\ ledger' = [ledger EXCEPT ![c] =
       IF reported THEN actual[c]
       ELSE IF BrokenRule = "refund-missing" THEN 0 ELSE quote[c]]
  /\ UNCHANGED <<quote, actual, issued, setAside, readable, badAdmission, refilled>>

(* An unreadable keeper cannot allocate, dispatch or settle. The other
 * keeper can still use authority that was already allocated to it. *)
LoseRecord(k) ==
  /\ readable[k]
  /\ readable' = [readable EXCEPT ![k] = FALSE]
  /\ UNCHANGED <<phase, quote, actual, ledger, issued, setAside, badAdmission, refilled>>

(* Restart discards live call state. An unresolved durable hold remains
 * charged, even if no dispatch can be proven. Terminal outcomes retained
 * here are history for verification and do not drive recovery. *)
Restart(k) ==
  /\ phase' = [c \in Calls |->
       IF Keeper(c) # k THEN phase[c]
       ELSE CASE phase[c] = "checked" -> "idle"
               [] phase[c] = "reserved" -> "cancelled"
               [] phase[c] = "in-flight" -> "lost"
               [] OTHER -> phase[c]]
  /\ quote' = [c \in Calls |->
       IF Keeper(c) = k /\ phase[c] = "checked" THEN 0 ELSE quote[c]]
  /\ ledger' = [c \in Calls |->
       IF BrokenRule = "forget-spending" /\ Keeper(c) = k /\ phase[c] = "reported"
       THEN 0 ELSE ledger[c]]
  /\ UNCHANGED <<actual, issued, setAside, readable, badAdmission>>
  /\ refilled' =
       (refilled \/ (\E l \in Links : Home(l) = k /\ Footprint(l)' < Footprint(l)))

Next ==
  \/ IssueShare
  \/ \E c \in Calls :
       \/ Check(c) \/ Reserve(c) \/ Dispatch(c) \/ PersistLate(c)
       \/ Settle(c, TRUE) \/ Settle(c, FALSE)
  \/ \E k \in Keepers : LoseRecord(k) \/ Restart(k)

Spec == Init /\ [][Next]_vars

(* These invariants isolate the rule failures from the quantitative bound.
 * The restart witness compares usable liabilities across the transition,
 * so a refill fails immediately, even before another call exploits it. *)
AdmissionSafety == ~badAdmission
RestartDoesNotRefill == ~refilled
DurableBeforeCall == \A c \in InFlight : ledger[c] = quote[c]
ShareBacked == issued => setAside = Share
MissingReportCharged == \A c \in Calls : phase[c] = "missing" => ledger[c] = quote[c]

(* A reported overrun can remain in Booked after its slot is released.
 * Live holds and posted overage share the same per-keeper error allowance.
 * A leaf needs at most one slot per call identity available beneath it. *)
Capacity(l) == Min(Slots[Home(l)], Cardinality(LocalCallsAt(l)))
PostedOverage(l) == Max(0, Booked(l) - Limit[l])
BookedOvershootBound ==
  \A l \in Links :
    PostedOverage(l) + InputError * Cardinality(LocalCallsAt(l) \cap Held)
      <= InputError * Capacity(l)

(* The issuer's share-backed exposure counts the full share plus all local
 * usage. Pooled exposure also includes any usage beyond the remote share,
 * since the parent cannot control the remote keeper's estimation error. *)
Exposure(l) == ShareExposure(l) + SumCalls(LocalCallsAt(l), actual)
LiveCount(l) == Cardinality(LocalCallsAt(l) \cap InFlight)
UnknownCount(l) == Cardinality(LocalCallsAt(l) \cap Unknown)
Errors(l) == PostedOverage(l) + InputError * (LiveCount(l) + UnknownCount(l))
Pooled == Exposure("issuer") + Max(0, Exposure("remote") - Share)
PhysicalOvershootBound ==
  /\ \A l \in Links : Exposure(l) <= Limit[l] + Errors(l)
  /\ Pooled <= Limit["issuer"] + Errors("issuer") + Errors("remote")

(* Negated reachability probes. The first saturates the local and remote
 * live allowances together. The second adds a lost call to the same
 * maximum, with the durable debit still in force. *)
AtLiveCapacity ==
  /\ issued
  /\ LiveCount("issuer") = Capacity("issuer")
  /\ LiveCount("remote") = Capacity("remote")
BelowLiveMaximum ==
  ~(AtLiveCapacity /\ Unknown = {}
    /\ Pooled = Limit["issuer"] + InputError * (Capacity("issuer") + Capacity("remote")))
BelowUnknownMaximum ==
  ~(AtLiveCapacity /\ phase["a2"] = "lost"
    /\ Pooled = Limit["issuer"] + InputError * (Capacity("issuer") + Capacity("remote") + 1))

(* The literal reading of an allowance only for calls currently in flight
 * fails even when all dispatched calls have provided accurate reports. *)
LiteralInFlightBound ==
  Exposure("issuer") <= Limit["issuer"] + InputError * LiveCount("issuer")
=============================================================================
