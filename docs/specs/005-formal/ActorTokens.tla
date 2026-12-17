---------------------------- MODULE ActorTokens ----------------------------
(* A signed document is a claim. Only a keeper decision authorizes a
   request. All actors other than the pinned owner are adversary-controlled,
   including supervisors and the holders of owner-signed tokens.

   A request supplies a proof rooted at one owner token. The keeper may
   have other signed documents available, but they cannot contribute scope
   to that proof. A placeholder pins the selected leaf and names a secret
   reference and use kind directly. Only resolution spends use budget. *)
EXTENDS Naturals, FiniteSets, Sequences

(* The signed context abstracts any offline signing order. These sets
   record signatures actually made, including malformed and over-wide
   claims. They contain no statement for the additional free draft slot. *)
CONSTANTS OwnerSigned, OtherSigned, Absent, AllowNestedEnroll, BrokenRule

(* A scope is an operation paired with a target. For use, the target
   includes both the reference and the use kind. The enroll marker applies
   to the scopes of whichever single parent the enrollment names. *)
Owner == "owner"
Keys == {"A", "B"}
None == "none"
Enroll == <<"enroll", "parent-scopes", None>>
East == <<"approve", "east", None>>
West == <<"approve", "west", None>>
Fetch == <<"use", "secret-1", "fetch">>
Exec == <<"use", "secret-2", "exec">>
Scopes == {Enroll, East, West, Fetch, Exec,
           <<"revoke", "issuer", None>>, <<"vault-setup", "vault", None>>}
UseScopes == {Fetch, Exec}
Attempts == {"attempt-1", "attempt-2"}
(* Attempt classes include facts about the actual caller. The first class
   requires B's identity. Either key can make an attempt in the second. *)
AttemptsFor(key) == IF key = "B" THEN Attempts ELSE {"attempt-2"}
Times == 0..2
(* An omitted policy permits either attempt. An omitted limit uses an
   unlimited sentinel outside the finite budget range. *)
Unlimited == 3
Limits == {0, 1, 2, Unlimited}

(* The kind is signed along with the payload. A document id is immutable
   within an execution once its body is selected. The draft id is a bounded
   input slot for one freely chosen non-owner signature. *)
Statement(id, kind, signer, holder, parent, scopes, expiry, policy, limit) ==
  [id |-> id, kind |-> kind, signer |-> signer, holder |-> holder,
   parent |-> parent, scopes |-> scopes, expiry |-> expiry,
   policy |-> policy, limit |-> limit]

(* This is the owner's signing history before the first keeper request.
   Its two tokens belong to the same key and have disjoint approval targets.
   Only the primary token permits enrollment. *)
FixtureOwnerHistory ==
  {Statement("primary", "token", Owner, "A", None,
             {Enroll, East, Fetch}, 1, {"attempt-1"}, 1),
   Statement("other", "token", Owner, "A", None,
             {West, Exec}, 2, Attempts, Unlimited)}

(* Additional adversary signatures exercise siblings and a live key cycle
   A -> B -> A -> B with distinct ids. "following" refers to the still
   unspecified draft id. A draft may refer back to it, forming an id cycle. *)
FixtureSignatures ==
  {Statement("child", "enrollment", "A", "B", "primary", {Fetch}, 1, Attempts, 1),
   Statement("sibling", "enrollment", "A", "B", "primary", {Fetch}, 1, Attempts, 1),
   Statement("supervisor", "enrollment", "A", "B", "primary",
             {Enroll, Fetch}, 1, Attempts, 1),
   Statement("return", "enrollment", "B", "A", "supervisor",
             {Enroll, Fetch}, 1, Attempts, 1),
   Statement("deep", "enrollment", "A", "B", "return", {Fetch}, 1, Attempts, 1),
   Statement("following", "enrollment", "B", "A", "draft", {Fetch}, 1, Attempts, 1)}

FixedSigned == OwnerSigned \cup OtherSigned
FixedIds == {d.id : d \in FixedSigned}
Ids == FixedIds \cup {"draft"}
ParentIds == Ids \cup {None, "missing"}

(* Ids name immutable signed payloads in one keeper namespace. Authenticity
   restricts who made each signature. Both sets can include invalid claims. *)
ASSUME /\ Cardinality(FixedIds) = Cardinality(FixedSigned)
       /\ FixedIds \cap {None, "missing", "draft"} = {}
       /\ \A d \in OwnerSigned : d.signer = Owner
       /\ \A d \in OtherSigned : d.signer \in Keys

VARIABLES
  now,           \* monotone keeper time, with exclusive expiry
  ended,         \* ids the keeper learned have ended
  draft,         \* selected draft body, if pinned by a placeholder
  pending,       \* outstanding opaque placeholders, including across siblings
  charged,       \* keeper's per-id accounting
  resolutions,   \* independent history of successful uses and their proofs
  observed       \* latest positive decision, checked in its original state

vars == <<now, ended, draft, pending, charged, resolutions, observed>>

Init ==
  /\ now = 0
  /\ ended = {}
  /\ draft = Absent
  /\ pending = {}
  /\ charged = [id \in Ids |-> 0]
  /\ resolutions = <<>>
  /\ observed = Absent

(* The supplied documents are authentic by construction. A non-owner may
   sign either kind and put any key, parent and claims in the payload. *)
Documents(extra) == IF extra = Absent THEN FixedSigned ELSE FixedSigned \cup {extra}
Document(docs, id) == CHOOSE d \in docs : d.id = id

(* Walk ids from the selected leaf. A missing id or repeated id cannot
   produce a proof. Repeated holder keys have no effect on this walk. *)
RECURSIVE ReadProof(_, _, _)
ReadProof(docs, id, seen) ==
  IF id = None THEN <<>>
  ELSE IF id \in seen \/ id \notin {d.id : d \in docs} THEN Absent
  ELSE LET head == Document(docs, id)
           tail == ReadProof(docs, head.parent, seen \cup {id})
       IN IF tail = Absent THEN Absent ELSE <<head>> \o tail

Root(path) == path[Len(path)]
Edges(path) == 1..(Len(path) - 1)
Ops(scopes) == {pair[1] : pair \in scopes}
ForOp(scopes, op) == {pair \in scopes : pair[1] = op}

(* Verification is performed on the presented proof, never at signing. *)
VerifySigners(path) ==
  /\ path # Absent
  /\ Root(path).kind = "token"
  /\ BrokenRule # "issuer" => Root(path).signer = Owner
  /\ \A i \in Edges(path) :
       /\ path[i].kind = "enrollment"
       /\ path[i].signer = path[i + 1].holder

(* With the union fault, a second document can lend scope while the named
   parent must still authorize enrollment. Even these extra documents must
   be live owner tokens, so the fault is solely in the source of scope. *)
ScopeSource(path, i) ==
  LET parent == path[i + 1]
  IN IF BrokenRule # "union" THEN parent.scopes
     ELSE parent.scopes \cup UNION
       {d.scopes : d \in {t \in OwnerSigned :
          t.holder = parent.holder /\ now < t.expiry /\ t.id \notin ended}}

VerifyScopes(path) ==
  \A i \in Edges(path) :
    LET child == path[i]
        source == ScopeSource(path, i)
    IN /\ Enroll \in path[i + 1].scopes
       /\ (~AllowNestedEnroll /\ BrokenRule # "enroll") => Enroll \notin child.scopes
       /\ BrokenRule # "operation" => Ops(child.scopes) \subseteq Ops(source)
       /\ BrokenRule # "target" =>
            \A op \in Ops(child.scopes) \cap Ops(source) :
              ForOp(child.scopes, op) \subseteq ForOp(source, op)

VerifyLifetime(path) ==
  /\ \A i \in (IF BrokenRule = "ancestor-live" THEN {1} ELSE DOMAIN path) :
       /\ path[i].id \notin ended
       /\ now < path[i].expiry
  /\ BrokenRule # "expiry" =>
       \A i \in Edges(path) : path[i].expiry <= path[i + 1].expiry

Verified(path) ==
  /\ VerifySigners(path)
  /\ VerifyScopes(path)
  /\ VerifyLifetime(path)

(* The request key and scope are covered by its signature. An operation
   other than use has no durable protocol effect in this model. A use
   request returns a handle that pins the proof leaf and the direct scope. *)
Decision(key, scope, path) == [key |-> key, scope |-> scope, path |-> path]

AcceptRequest(path, extra) ==
  \E key \in Keys, scope \in Scopes :
    /\ key = path[1].holder
    /\ scope \in path[1].scopes
    /\ observed' = Decision(key, scope, path)
    /\ IF scope \in UseScopes
       THEN LET handle == [leaf |-> path[1].id, key |-> key, scope |-> scope]
            IN /\ handle \notin pending
               /\ pending' = pending \cup {handle}
               /\ draft' = extra
       ELSE /\ pending = {}
            /\ UNCHANGED <<pending, draft>>
    /\ UNCHANGED <<now, ended, charged, resolutions>>

PresentKnown ==
  \E leaf \in Ids :
    LET path == ReadProof(Documents(draft), leaf, {})
    IN /\ Verified(path)
       /\ AcceptRequest(path, draft)

(* Offline signing has no keeper effect. At presentation the adversary can
   supply any combination of fields in the draft slot. Keeper checks are
   factored by the fields they read, to avoid enumerating policy and budget
   payloads for a proof the keeper already rejects. Both the draft and a
   document naming it can be the leaf. *)
PresentDraft ==
  /\ draft = Absent
  /\ \E signer, holder \in Keys, parent \in ParentIds,
         kind \in {"token", "enrollment"}, leaf \in {"draft", "following"} :
       LET Make(scopes, expiry, policy, limit) ==
             Statement("draft", kind, signer, holder, parent, scopes, expiry, policy, limit)
           Proof(extra) == ReadProof(Documents(extra), leaf, {})
           shape == Proof(Make({}, 0, {}, 0))
       IN /\ VerifySigners(shape)
          /\ \E scopes \in SUBSET Scopes :
               /\ VerifyScopes(Proof(Make(scopes, 0, {}, 0)))
               /\ \E expiry \in Times :
                    /\ VerifyLifetime(Proof(Make(scopes, expiry, {}, 0)))
                    /\ \E policy \in SUBSET Attempts, limit \in Limits :
                         LET extra == Make(scopes, expiry, policy, limit)
                         IN AcceptRequest(Proof(extra), extra)

(* Budget and policy refer to the same chain as authority. The successful
   resolution and all charges are one action, shared by all descendants. *)
WithinBudget(id, limit) ==
  IF limit = Unlimited THEN TRUE ELSE charged[id] < limit

Resolve(path, handle, attempt) ==
  LET policyLinks == IF BrokenRule = "policy" THEN {1} ELSE DOMAIN path
      chargeLinks == IF BrokenRule = "limit" THEN {1} ELSE DOMAIN path
      chargedIds == {path[i].id : i \in chargeLinks}
      decision == Decision(handle.key, handle.scope, path)
  IN /\ Verified(path)
     /\ handle.key = path[1].holder
     /\ handle.scope \in path[1].scopes
     /\ \A i \in policyLinks : attempt \in path[i].policy
     /\ \A i \in chargeLinks : WithinBudget(path[i].id, path[i].limit)
     /\ charged' = [id \in Ids |-> charged[id] + (IF id \in chargedIds THEN 1 ELSE 0)]
     /\ resolutions' = Append(resolutions, [decision |-> decision, attempt |-> attempt])
     /\ observed' = decision
     /\ pending' = pending \ {handle}
     /\ UNCHANGED <<now, ended, draft>>

ResolveAtDepth(depths) ==
  /\ Len(resolutions) < 2
  /\ \E handle \in pending :
       LET path == ReadProof(Documents(draft), handle.leaf, {})
       IN /\ path # Absent
          /\ Len(path) \in depths
          /\ \E attempt \in AttemptsFor(handle.key) : Resolve(path, handle, attempt)

(* Classify successful resolutions by proof length so coverage can witness
   both one-level and deeper enrollments, independently of direct uses. *)
ResolveDirect == pending # {} /\ ResolveAtDepth({1})
ResolveEnrolled == pending # {} /\ ResolveAtDepth(2..3)
ResolveDeep == pending # {} /\ ResolveAtDepth(4..Cardinality(Ids))

(* End abstracts a valid end notice received by the keeper. One end is
   sufficient to challenge revalidation anywhere on the bounded proof. *)
End ==
  /\ ended = {}
  /\ \E id \in Ids : ended' = {id}
  /\ observed' = Absent
  /\ UNCHANGED <<now, draft, pending, charged, resolutions>>

Tick ==
  /\ now < 2
  /\ now' = now + 1
  /\ observed' = Absent
  /\ UNCHANGED <<ended, draft, pending, charged, resolutions>>

(* A non-use decision has no modeled effects and ends its probe. A resolved
   placeholder can be followed by another request against the same budgets. *)
CanContinue == ~(observed # Absent /\ observed.scope \notin UseScopes)
CanRequest == CanContinue /\ Cardinality(pending) < 2 /\ Len(resolutions) < 2
EndNotice == CanContinue /\ End
AdvanceTime == CanContinue /\ Tick
RequestKnown == CanRequest /\ PresentKnown
RequestDraft == CanRequest /\ PresentDraft

Next ==
  \/ EndNotice
  \/ AdvanceTime
  \/ RequestKnown
  \/ RequestDraft
  \/ ResolveDirect
  \/ ResolveEnrolled
  \/ ResolveDeep

Spec == Init /\ [][Next]_vars

(* Invariants describe successful decisions independently of the keeper
   predicates above. They inspect signed records and actual resolution
   history. In particular BudgetSafety never consults keeper counters. *)
TypeOK ==
  /\ now \in Times
  /\ ended \subseteq Ids
  /\ charged \in [Ids -> 0..2]
  /\ Len(resolutions) <= 2
  /\ Cardinality(pending) <= 2
  /\ pending \subseteq [leaf : Ids, key : Keys, scope : UseScopes]

OwnerAuthority ==
  observed # Absent =>
    LET proof == observed.path
    IN /\ observed.key = proof[1].holder
       /\ proof[Len(proof)] \in OwnerSigned
       /\ Cardinality({proof[i].id : i \in DOMAIN proof}) = Len(proof)
       /\ \A i \in DOMAIN proof :
            /\ observed.scope \in proof[i].scopes
            /\ proof[i].id \notin ended
            /\ now < proof[i].expiry
       /\ \A i \in 1..(Len(proof) - 1) :
            /\ proof[i].kind = "enrollment"
            /\ proof[i].parent = proof[i + 1].id
            /\ proof[i].signer = proof[i + 1].holder
            /\ Enroll \in proof[i + 1].scopes

ScopeNarrowing ==
  observed # Absent =>
    LET proof == observed.path
    IN \A i \in 1..(Len(proof) - 1) : proof[i].scopes \subseteq proof[i + 1].scopes

ExpiryNarrowing ==
  observed # Absent =>
    LET proof == observed.path
    IN \A i \in 1..(Len(proof) - 1) : proof[i].expiry <= proof[i + 1].expiry

OneLevelEnrollment ==
  (~AllowNestedEnroll /\ observed # Absent) =>
    LET proof == observed.path
    IN /\ Len(proof) <= 2
       /\ \A i \in 1..(Len(proof) - 1) : Enroll \notin proof[i].scopes

PolicySafety ==
  \A r \in DOMAIN resolutions :
    \A d \in {resolutions[r].decision.path[i] :
                i \in DOMAIN resolutions[r].decision.path} :
      resolutions[r].attempt \in d.policy

(* Count each successful use once for every id in its proof, including its
   leaf. Two uses on different branches still count against a shared id. *)
UsedDocs ==
  UNION {{resolutions[r].decision.path[i] : i \in DOMAIN resolutions[r].decision.path} :
           r \in DOMAIN resolutions}

BudgetSafety ==
  \A d \in UsedDocs :
    IF d.limit = Unlimited THEN TRUE
    ELSE Cardinality({r \in DOMAIN resolutions :
            \E i \in DOMAIN resolutions[r].decision.path :
                 resolutions[r].decision.path[i].id = d.id}) <= d.limit
=============================================================================
