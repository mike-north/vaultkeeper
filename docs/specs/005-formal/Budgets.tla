------------------------------- MODULE Budgets -------------------------------
(* Metered accounting for an issuer with two local children and one child
 * at an independent keeper. Metering uses fixed, live statements. The
 * instance model checks restart and identity separately. Provider usage
 * remains as evidence outside the in-memory accounting. *)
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
  ledger,      \* In-memory per-call debit, indexed by call and chain.
  issued,      \* Whether the remote child has received its fixed share.
  setAside,    \* In-memory debit of the share against the issuer.
  badAdmission \* Evidence of a reservation beyond a link's true balance.

vars == <<phase, quote, actual, ledger, issued, setAside, badAdmission>>

(* A reserved slot includes the window before dispatch. An unknown outcome
 * can still incur provider usage after the keeper loses the call. *)
Held == {c \in Calls : phase[c] \in {"reserved", "in-flight"}}
InFlight == {c \in Calls : phase[c] = "in-flight"}
Unknown == {c \in Calls : phase[c] \in {"missing", "lost"}}
ReservedPhases == {"reserved", "in-flight", "reported", "missing", "lost"}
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

(* Available headroom includes holds and settled charges in keeper memory. *)
HoldOrDebit(c) == IF c \in Held THEN quote[c] ELSE ledger[c]
Footprint(l) ==
  (IF l = "issuer" THEN setAside ELSE 0)
  + SumCalls({c \in Calls : l \in ChargedLinks(c)}, [c \in Calls |-> HoldOrDebit(c)])
Remaining(l) == Limit[l] - Footprint(l)

(* Booked exposure reassesses the protocol from the observed call outcomes
 * and signed chain. It is independent of the ledger used to admit calls.
 * Missing reports and lost calls retain the full quote. *)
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
  /\ badAdmission \in BOOLEAN

Init ==
  /\ phase = [c \in Calls |-> "idle"]
  /\ quote = [c \in Calls |-> 0]
  /\ actual = [c \in Calls |-> 0]
  /\ ledger = [c \in Calls |-> 0]
  /\ issued = FALSE
  /\ setAside = 0
  /\ badAdmission = FALSE

(* Issuance atomically sets aside the share in the issuer's memory. *)
IssueShare ==
  /\ ~issued
  /\ Remaining("issuer") >= Share
  /\ issued' = TRUE
  /\ setAside' = IF BrokenRule = "unfunded-share" THEN 0 ELSE Share
  /\ UNCHANGED <<phase, quote, actual, ledger, badAdmission>>

(* The smallest balance on the charged chain controls the cap. A call is
 * refused if that balance cannot cover even the estimated input. *)
Room(c) == LET balances == {Remaining(l) : l \in ChargedLinks(c)}
           IN CHOOSE b \in balances : \A other \in balances : b <= other
CanQuote(c) == Room(c) >= Estimate
QuotedAmount(c) == Min(Estimate + RequestedCap(c), Room(c))
EnabledKeeper(c) == Keeper(c) = "remote" => issued

(* Only the non-atomic variant carries a quote across a scheduling gap.
 * A second request can check against the same headroom in that gap. *)
Check(c) ==
  /\ BrokenRule = "nonatomic"
  /\ phase[c] = "idle"
  /\ EnabledKeeper(c)
  /\ CanQuote(c)
  /\ phase' = [phase EXCEPT ![c] = "checked"]
  /\ quote' = [quote EXCEPT ![c] = QuotedAmount(c)]
  /\ UNCHANGED <<actual, ledger, issued, setAside, badAdmission>>

(* In the passing protocol, authorization and all reservation debits
 * commit together in memory before dispatch. *)
Reserve(c) ==
  /\ EnabledKeeper(c)
  /\ Cardinality({d \in Held : Keeper(d) = Keeper(c)}) < Slots[Keeper(c)]
  /\ IF BrokenRule = "nonatomic"
     THEN phase[c] = "checked"
     ELSE phase[c] = "idle" /\ CanQuote(c)
  /\ LET amount == IF BrokenRule = "nonatomic" THEN quote[c] ELSE QuotedAmount(c)
     IN /\ phase' = [phase EXCEPT ![c] = "reserved"]
        /\ quote' = [quote EXCEPT ![c] = amount]
        /\ ledger' = [ledger EXCEPT ![c] = amount]
        /\ badAdmission' =
             (badAdmission \/ (\E l \in Chain(c) : Booked(l) + amount > Limit[l]))
  /\ UNCHANGED <<actual, issued, setAside>>

(* Dispatch is the first externally consequential step. The provider may
 * use less input and output than reserved. Actual input can also exceed
 * the estimate by at most InputError. The provider honors the output cap. *)
Dispatch(c) ==
  /\ phase[c] = "reserved"
  /\ EnabledKeeper(c)
  /\ \E input \in 0..(Estimate + InputError), output \in 0..(quote[c] - Estimate) :
       actual' = [actual EXCEPT ![c] = input + output]
  /\ phase' = [phase EXCEPT ![c] = "in-flight"]
  /\ UNCHANGED <<quote, ledger, issued, setAside, badAdmission>>

(* Settlement replaces the hold with the final debit in one in-memory step.
 * A trusted report can increase the debit. Without one the hold becomes
 * the debit, since the provider could have used the entire reservation. *)
Settle(c, reported) ==
  /\ c \in InFlight
  /\ EnabledKeeper(c)
  /\ phase' = [phase EXCEPT ![c] = IF reported THEN "reported" ELSE "missing"]
  /\ ledger' = [ledger EXCEPT ![c] =
       IF reported THEN actual[c]
       ELSE IF BrokenRule = "refund-missing" THEN 0 ELSE quote[c]]
  /\ UNCHANGED <<quote, actual, issued, setAside, badAdmission>>

(* A dispatched call can lose its report while the keeper remains live.
 * Its reservation remains charged and its actual usage remains exposure. *)
LoseCall(c) ==
  /\ c \in InFlight
  /\ phase' = [phase EXCEPT ![c] = "lost"]
  /\ UNCHANGED <<quote, actual, ledger, issued, setAside, badAdmission>>

Next ==
  \/ IssueShare
  \/ \E c \in Calls :
       \/ Check(c) \/ Reserve(c) \/ Dispatch(c) \/ LoseCall(c)
       \/ Settle(c, TRUE) \/ Settle(c, FALSE)

(* Independent checks expose each weakened metering rule. *)
AdmissionSafety == ~badAdmission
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
 * maximum, while its in-memory debit remains in force. *)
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

(* This finite lifecycle model separates signed statement identity from
 * volatile counts. The owner can issue two distinct parent statements;
 * each can fund at most one child statement at a separate keeper. History
 * records are proof witnesses, never consulted by admission or restart. *)
Parents == {"p0", "p1"}
Children == {"c0", "c1"}
Statements == Parents \cup Children
ChildOf(p) == IF p = "p0" THEN "c0" ELSE "c1"
NoInstance == <<"none", -1>>
StatementCap(s) == IF s \in Parents THEN 2 ELSE 1

VARIABLES instance, named, memory, used, funded, wrongInstance, restarted
instanceVars == <<instance, named, memory, used, funded, wrongInstance, restarted>>

InstanceInit ==
  /\ instance = [k \in Keepers |-> 0]
  /\ named = [s \in Statements |-> NoInstance]
  /\ memory = [k \in Keepers |-> [s \in Statements |-> 0]]
  /\ used = [s \in Statements |-> 0]
  /\ funded = {}
  /\ wrongInstance = FALSE
  /\ restarted = FALSE

(* The owner can reissue only as a new signed statement. *)
IssueParent(p) ==
  /\ named[p] = NoInstance
  /\ named' = [named EXCEPT ![p] = <<"local", instance["local"]>>]
  /\ UNCHANGED <<instance, memory, used, funded, wrongInstance, restarted>>

ValidAt(s, k) ==
  /\ named[s] # NoInstance
  /\ named[s][1] = k
  /\ (BrokenRule = "no-instance-check" \/ named[s][2] = instance[k])

(* The share belongs to the child instance, and consuming it is represented
 * at the parent by the irrevocable allocation made at issuance. *)
IssueChild(p) ==
  LET c == ChildOf(p)
  IN /\ ValidAt(p, "local")
     /\ named[c] = NoInstance
     /\ memory["local"][p] + StatementCap(c) <= StatementCap(p)
     /\ named' = [named EXCEPT ![c] = <<"remote", instance["remote"]>>]
     /\ memory' = [memory EXCEPT !["local"][p] = @ + StatementCap(c)]
     /\ funded' = funded \cup {p}
     /\ UNCHANGED <<instance, used, wrongInstance, restarted>>

(* A use consumes one unit, modeling exact use counts or a metered
 * reservation. Provider estimation error is checked by the other model. *)
Spend(s, k) ==
     /\ ValidAt(s, k)
     /\ memory[k][s] < StatementCap(s)
     /\ memory' = [memory EXCEPT ![k][s] = @ + 1]
     /\ used' = [used EXCEPT ![s] = @ + 1]
     /\ wrongInstance' = (wrongInstance \/ named[s] # <<k, instance[k]>>)
     /\ UNCHANGED <<instance, named, funded, restarted>>

(* Instance numbers abstract fresh random identifiers: no identifier is
 * reused. The finite range bounds TLC runs, not the freshness argument. *)
StartAgain(k) ==
  /\ instance[k] < 2
  /\ instance' = [instance EXCEPT ![k] = @ + 1]
  /\ memory' = [memory EXCEPT ![k] = [s \in Statements |-> 0]]
  /\ restarted' = TRUE
  /\ UNCHANGED <<named, used, funded, wrongInstance>>

InstanceNext ==
  \/ \E p \in Parents : IssueParent(p) \/ IssueChild(p)
  \/ \E s \in Statements, k \in Keepers : Spend(s, k)
  \/ \E k \in Keepers : StartAgain(k)
(* Each configuration holds the other abstraction at its initial state. *)
Spec == Init /\ InstanceInit /\ [][Next /\ UNCHANGED instanceVars]_<<vars, instanceVars>>
InstanceSpec == Init /\ InstanceInit /\ [][InstanceNext /\ UNCHANGED vars]_<<vars, instanceVars>>

InstanceTypeOK ==
  /\ instance \in [Keepers -> 0..2]
  /\ named \in [Statements -> ({NoInstance} \cup (Keepers \X (0..2)))]
  /\ memory \in [Keepers -> [Statements -> 0..2]]
  /\ used \in [Statements -> 0..3]
  /\ funded \subseteq Parents
  /\ wrongInstance \in BOOLEAN
  /\ restarted \in BOOLEAN
StatementLimit ==
  \A s \in Statements : used[s] + (IF s \in funded THEN 1 ELSE 0) <= StatementCap(s)
NamedInstanceOnly == ~wrongInstance
FundedShares == \A p \in Parents : named[ChildOf(p)] # NoInstance => p \in funded
BeforeRestartReissueShare ==
  ~(restarted /\ named["p0"] # NoInstance /\ named["p1"] # NoInstance
    /\ named["p0"][2] < named["p1"][2] /\ "p1" \in funded)
=============================================================================
