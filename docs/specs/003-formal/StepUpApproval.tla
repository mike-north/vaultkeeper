--------------------------- MODULE StepUpApproval ---------------------------
(***************************************************************************)
(* Step-up: the keeper needs evidence of a human before it performs a      *)
(* request, and gets it across a relay it does not trust.                  *)
(*                                                                         *)
(* A "digest" stands for the hash of the exact request: the asset, the     *)
(* operation and the target.  For a change-set approval it is the hash of  *)
(* the manifest to be signed.  The model is the same.                      *)
(*                                                                         *)
(* The party that asks is not trusted (it is an agent), and neither is the *)
(* relay.  The relay can replay any response, deliver it to any pending    *)
(* request, and drop anything.  When AuthenticRequests is FALSE it can     *)
(* also change what the approver is shown.  Nobody but the approver can    *)
(* make an assertion: that is the signature assumption.                    *)
(*                                                                         *)
(*   BindDigest         TRUE = the approver's signature covers the digest  *)
(*                             it displayed (WebAuthn challenge =          *)
(*                             hash(nonce, request)).                      *)
(*                      FALSE = it covers the nonce alone.                 *)
(*   SingleUse          TRUE = a nonce is accepted at most once.           *)
(*   AuthenticRequests  TRUE = the approver only displays requests that    *)
(*                             carry the keeper's own signature.           *)
(*                                                                         *)
(* The recommended design is (TRUE, TRUE, TRUE).  TLC shows that           *)
(* BindDigest and SingleUse are each necessary, and that with BindDigest   *)
(* the safety properties hold even when AuthenticRequests is FALSE.        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Digests, Nonces, BindDigest, SingleUse, AuthenticRequests, MaxPerform

NoDigest == "none"

VARIABLES
  asked,       \* every [nonce, digest] the keeper ever asked about
  pending,     \* the ones still waiting for an answer
  used,        \* nonces the keeper has accepted
  shown,       \* [nonce, digest] pairs the approver's screen displayed
  approvals,   \* [nonce, digest] pairs the human approved, as displayed
  wire,        \* assertions on the relay: [nonce, covers]
  performed    \* how many times each digest was performed

vars == <<asked, pending, used, shown, approvals, wire, performed>>

Pair == [nonce : Nonces, digest : Digests]

TypeOK ==
  /\ asked \subseteq Pair
  /\ pending \subseteq asked
  /\ used \subseteq Nonces
  /\ shown \subseteq Pair
  /\ approvals \subseteq shown
  /\ wire \subseteq [nonce : Nonces, covers : Digests \cup {NoDigest}]
  /\ performed \in [Digests -> 0..MaxPerform]

Init ==
  /\ asked = {} /\ pending = {} /\ used = {}
  /\ shown = {} /\ approvals = {} /\ wire = {}
  /\ performed = [d \in Digests |-> 0]

(* An agent's request hits a step-up decision.  Fresh nonce each time.     *)
Ask(n, d) ==
  /\ \A p \in asked : p.nonce # n
  /\ asked' = asked \cup {[nonce |-> n, digest |-> d]}
  /\ pending' = pending \cup {[nonce |-> n, digest |-> d]}
  /\ UNCHANGED <<used, shown, approvals, wire, performed>>

(* The approver's device displays a request.                               *)
Show(n, d) ==
  /\ IF AuthenticRequests
       THEN [nonce |-> n, digest |-> d] \in asked
       ELSE \E p \in asked : p.nonce = n      \* the relay rewrote the summary
  /\ shown' = shown \cup {[nonce |-> n, digest |-> d]}
  /\ UNCHANGED <<asked, pending, used, approvals, wire, performed>>

(* The human approves what the screen shows; the authenticator signs.      *)
Approve(s) ==
  /\ s \in shown
  /\ approvals' = approvals \cup {s}
  /\ wire' = wire \cup {[nonce |-> s.nonce,
                         covers |-> IF BindDigest THEN s.digest ELSE NoDigest]}
  /\ UNCHANGED <<asked, pending, used, shown, performed>>

(* The keeper accepts an assertion for a pending request and performs it.  *)
Accept(p, m) ==
  /\ p \in pending
  /\ m \in wire
  /\ m.nonce = p.nonce
  /\ BindDigest => m.covers = p.digest
  /\ SingleUse => p.nonce \notin used
  /\ performed[p.digest] < MaxPerform
  /\ performed' = [performed EXCEPT ![p.digest] = @ + 1]
  /\ used' = used \cup {p.nonce}
  /\ pending' = IF SingleUse THEN pending \ {p} ELSE pending
  /\ UNCHANGED <<asked, shown, approvals, wire>>

(* No answer in time, a decline, or a failed check: the request is denied. *)
Timeout(p) ==
  /\ p \in pending
  /\ pending' = pending \ {p}
  /\ UNCHANGED <<asked, used, shown, approvals, wire, performed>>

Next ==
  \/ \E n \in Nonces, d \in Digests : Ask(n, d) \/ Show(n, d)
  \/ \E s \in shown : Approve(s)
  \/ \E p \in pending, m \in wire : Accept(p, m)
  \/ \E p \in pending : Timeout(p)

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)
ApprovalsOf(d) == {a \in approvals : a.digest = d}

(* A1. What is performed is what a human saw and approved.                 *)
WhatYouSeeIsWhatIsDone ==
  \A d \in Digests : performed[d] > 0 => ApprovalsOf(d) # {}

(* A2. One approval, one performance.  Covering retries for a while is a   *)
(*     lease issued on the strength of the approval, not a second use of   *)
(*     the approval.                                                       *)
NoReplay ==
  \A d \in Digests : performed[d] <= Cardinality(ApprovalsOf(d))
=============================================================================
