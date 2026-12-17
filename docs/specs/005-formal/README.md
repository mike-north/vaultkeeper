# Formal model for actor tokens

`ActorTokens.tla` checks that every keeper decision for a signed request
traces the requested operation and target through a single live chain to a
token the pinned owner actually signed. It also checks that resolving an
opaque secret placeholder obeys every policy and spends against every use
limit on that chain. [Actor-token spec, §§1, 3–5](../005-actor-tokens.md)

## Run the model

Run from this directory with Java and
[`tla2tools.jar`](https://github.com/tlaplus/tlaplus/releases). The results
below use TLC 2.16 and one worker.

```sh
java -cp /path/to/tla2tools.jar tlc2.TLC -deadlock -workers 1 -coverage 1 \
  -config ActorTokens_ok_one_level.cfg ActorTokens.tla
java -cp /path/to/tla2tools.jar tlc2.TLC -deadlock -workers 1 -coverage 1 \
  -config ActorTokens_ok_deep.cfg ActorTokens.tla
java -cp /path/to/tla2tools.jar tlc2.TLC -deadlock -workers 1 \
  -config ActorTokens_bad_limit.cfg ActorTokens.tla
```

Substitute any configuration from the table. `-deadlock` disables deadlock
reporting because the model has legitimate terminal states. Coverage in the
passing runs reports successful transitions by action. Remove the generated
`states/` directory after running TLC.

## Results

Each row names an `ActorTokens_<configuration>.cfg` file. Each failing run
changes one keeper rule from `ok_one_level`. The counts for failing runs are
the distinct states TLC found before halting at the first counterexample.

| Configuration       | Rule changed                                                | Distinct states | Result                        |
| ------------------- | ----------------------------------------------------------- | --------------: | ----------------------------- |
| `ok_one_level`      | Enrollments cannot confer `enroll`                          |          94,085 | Pass                          |
| `ok_deep`           | Enrollments can pass on `enroll` if the parent holds it     |         986,362 | Pass                          |
| `bad_operation`     | A child can add an operation                                |              51 | Violates `OwnerAuthority`     |
| `bad_target`        | A child can add a target for an existing operation          |              35 | Violates `OwnerAuthority`     |
| `bad_expiry`        | A child's stated expiry can be later than its parent's      |              35 | Violates `ExpiryNarrowing`    |
| `bad_union`         | Other owner tokens held by the signer can contribute scope  |              35 | Violates `OwnerAuthority`     |
| `bad_ancestor_live` | Only the leaf is checked for ending and expiry              |             291 | Violates `OwnerAuthority`     |
| `bad_issuer`        | A non-owner signature can authenticate a root token         |              19 | Violates `OwnerAuthority`     |
| `bad_enroll`        | A child can carry `enroll` with the one-level rule selected |              19 | Violates `OneLevelEnrollment` |
| `bad_policy`        | Resolution evaluates only the leaf's policy                 |           1,187 | Violates `PolicySafety`       |
| `bad_limit`         | Resolution checks and spends only the leaf's limit          |          18,201 | Violates `BudgetSafety`       |

Coverage in `ok_one_level` reports successful `ResolveEnrolled` steps.
They use exactly one enrollment under that configuration's invariant.
Coverage in `ok_deep` reports successful `ResolveDeep` steps, which require
at least three enrollments beneath the owner token. The fixture path
`primary → supervisor → return → deep` uses the holder keys A, B, A, B.

The budget counterexample starts with two outstanding sibling placeholders.
Both resolve while their shared parent has a one-use limit. In the policy
counterexample, a child permits `attempt-2` and the parent permits only
`attempt-1`. The union counterexample accepts `approve` on `west` by taking
it from the signer's other owner token. The chosen parent only authorizes
approval on `east`.

## Properties and bounds

The keeper validates signed documents at presentation and revalidates at
resolution. `OwnerAuthority` inspects the recorded decision in the state
where it occurred. It checks that the requested pair belongs to every link,
that the links name and authenticate their respective parents, that every
link is live, and that the root signed document is in the owner's signing
history. It uses neither the keeper's proof verifier nor its liveness
predicates. `ScopeNarrowing` also compares the complete scope sets of
adjacent links, including scopes the request did not exercise.
`ExpiryNarrowing` and `OneLevelEnrollment` check the stated lifetime bound
and the one-level enrollment rule independently of owner authority.

`PolicySafety` checks each resolved attempt against the policy in each
signed document in its recorded proof. `BudgetSafety` counts successful
resolutions by link from the same history, independently of the keeper's
counters. A descendant's use counts toward each ancestor, even when the
descendant and ancestor are held by the same key.

- There is one keeper, one pinned owner, and two non-owner keys. The signed
  context contains two owner tokens held by the same key and six enrollment
  fixtures. The two keys can supervise each other through distinct
  enrollment ids.
- In addition to the signed context, the bounded runs admit one freely
  chosen adversary document per execution. Either non-owner key can sign
  either statement kind, select either holder, choose any parent id
  including its own or a missing id, and choose any combination of scope,
  expiry, policy and limit in the domains below. A fixture can name this
  document, so even a malformed interior link and a cycle of document ids
  can be presented. The signed context itself is a model input. Its
  non-owner statements have no authority constraints at signing time.
- Signing is offline. The model makes signatures available regardless of
  signing order because signing has no keeper effect and a statement may
  name an id before its document is available. Denied presentations have
  no state effect. An accepted control operation ends its probe because the
  operation's effects are outside the model.
- There are seven operation–target pairs spanning five operations, with two
  approval targets and two secret-reference/use-kind pairs. Policies can
  allow any subset of two attempt classes, one of which requires key B as
  the actual caller. A missing policy permits either class. Each limit is
  zero, one, two, or unlimited.
- Time and expiry range from zero through two, with expiry exclusive. The
  keeper can receive one end notice for any id. Up to two placeholders may
  be outstanding, and each trace records at most two successful resolutions.

**TLC checks bounded sizes only.** The configurations exercise the chosen
signed context and the bounded adversary input, time, and request histories.

## Rule interactions

- The one-level rule imposes an additional restriction per enrollment
  chain. A key can still hold `enroll` through a separate owner token. In
  the deeper configuration a supervisor can pass on `enroll` only through
  the same parent that supplies the rest of the enrollment's authority.
- The target check preserves each operation–target pairing. Authority on a
  target for one operation contributes nothing to a different operation.
  A target in another token held by the same signer contributes nothing to
  the named parent's scope.
- An ancestor's expiry still cuts off a child with a later declared expiry
  when the keeper checks every link. Conversely, when expiry narrows along
  the chain, an unexpired leaf implies unexpired ancestors. The failure in
  `bad_ancestor_live` comes from an ended parent. The later declaration in
  `bad_expiry` violates the signed lifetime rule while all links are live.
- A repeated key is compatible with a finite proof. A cycle of document ids
  cannot reach the owner root. The model assumes one immutable signed
  payload per id. A keeper needs stable document identity for the parent
  binding, endings, and cumulative accounting.

## Not modeled

Cryptography and signature formats, signing-device custody and presence,
request freshness and replay protection, owner rotation, authorization and
transport of end notices, crash and restart, rollback and durable storage,
separate keepers or budget shares, policy syntax and the keeper's policy
floor, backend and delivery behavior, secret bytes and side channels, and
liveness. Only the opaque placeholder and its direct reference and use kind
are modeled. The successful resolution and its charges form one atomic
action.

## Paper argument for any finite chain length

TLC did not check this argument. At the root, authenticity and the pinned
owner check establish a token the owner actually signed. For each next link,
the signed parent id names a single verified parent whose holder signed the
enrollment. The parent holds `enroll`, and the child's operation–target pairs
are a subset of the parent's. By induction, every pair at the leaf belongs
to every earlier link and to the owner token. The keeper checks that the
leaf holder signed the request and that each link is live at the decision,
including at placeholder resolution. The proof uses the number of document
links, so repeated holder keys and permission to pass on `enroll` leave the
induction intact.

A successful resolution requires the actual attempt to belong to each
policy on the proof. Starting from zero uses, each resolution checks the
remaining budget at every link before atomically adding one use to each.
Every finite limit therefore still bounds the number of successful uses at
or below its link after the step. The same argument applies when different
descendants share the link, since they check and increment the same count.

## Metered budgets

[Budgets.tla](Budgets.tla) models the accounting in
[§§4.4–4.5 and §5](../005-actor-tokens.md#45-metered-budgets). One keeper
serves an issuer and two sibling children. The issuer has six units and
can set aside two for a third child at an independent keeper. Each local
child has a four-unit limit. Four call identities allow two concurrent
local reservations and one remote reservation. The runs use integer units,
an input estimate of one, and at most one extra input unit per call. The
provider honors the clamped output cap, including zero, and reports actual
usage when it supplies a report.

The keeper takes the smallest remaining balance across the applicable
chain. It refuses the call if that balance cannot cover the estimated
input. Otherwise it clamps the output cap to the balance left after the
estimated input, then reserves both in the same transaction as the check.
The remote keeper uses only its share balance. The issuer accounts for the
entire share once, from issuance onward. The model assumes successful
authorization and policy checks. Expiry, revocation, renewal, share
reclamation and inaccurate usage reports are outside its scope.

### Durable records and restart

- Before a provider request can leave the keeper, persist the reservation
  amount and its binding to the call, budget unit and stable identities of
  all charged links. The admission check and atomic write must serialize
  with other operations on those balances.
- Before the remote token can be used, persist the issuer's share debit
  and its binding to the child's budget. The remote keeper retains its
  own cumulative debits and outstanding reservations on the same terms.
- Settle by durably and atomically replacing the hold across the chain
  with the reported amount, or with the full reservation if the report
  is missing. Make any returned balance available after that durable
  replacement. Reported usage can increase the debit.
- On restart, retain settled debits and share debits. Treat every
  unresolved durable reservation as fully charged, including one whose
  dispatch status is unknown. A missing or unreadable expected ledger
  disables spending at its keeper, including after restart. An already
  funded remote keeper can still spend its share. As with the ended-id
  record in §5, undetected replacement with an older ledger is outside
  the guarantee.

### Overshoot bound

For a link with limit **L**, let **B** be its booked units, including
reported usage, full reservations for unsettled or abandoned calls without
a report, and shares already issued. Let **O = max(0, B − L)** be the
booked overage. Let **H** count outstanding holds, including reservations
awaiting dispatch, and **F** count dispatched calls still in flight. Let
**U** count dispatched calls with a missing report or lost call state,
**C** be the maximum concurrent holds affecting the link, and **e** be
the maximum input underestimation per call.

- **O + e × H ≤ e × C** is checked by **BookedOvershootBound**. Each
  admission leaves booked units within the limit. Settlement can increase
  booked overage by at most **e** while releasing a hold. Losing a hold to
  restart or a missing report preserves its booked amount.
- **Exposure ≤ L + O + e × (F + U)** is checked by
  **PhysicalOvershootBound**. Exposure includes actual usage beneath the
  link at its own keeper and the full shares it has set aside. A reported
  call is already included in **B**. Each unreported dispatch can cost
  up to **e** above its reservation. Together the invariants give
  **Exposure ≤ L + e × (C + U)**.
- Across both keepers, issuer exposure is local usage plus the greater of
  the issued share and actual remote usage. The invariant adds the remote
  error allowance to the issuer's local allowance, accounting for remote
  overage while counting the share once.

The live tightness trace reserves two units for each local sibling and
two at the remote keeper. All three calls use three units. Issuer
exposure including the share reaches **8 = 6 + 2**. Exposure across both
keepers reaches **9 = 6 + 2 + 1**. The second trace first loses an issuer
call to restart after reserving one unit for a call that uses two. Its
debit survives. With both siblings and the remote call then in flight,
exposure across both keepers reaches **10 = 6 + 2 + 1 + 1**. This attains
the bound with one lost call and exercises clamping a request to zero
output.

### Reading §4.5 against the model

- The per-call overshoot statement holds if the provider honors the
  output cap and input underestimation has a known bound. An aggregate
  allowance only for calls currently in flight is false. In the literal
  trace the issuer sets aside two, and one local child reserves four and
  reports five. The issuer still has seven units of exposure against six
  after the last call settles. An accurate report posts the overage to the
  ledger. A missing report or restart can leave up to **e** of usage
  above the debit per affected call. This uncertainty can accumulate
  across successive calls at fixed concurrency.
- The share-plus-spend claim holds for booked amounts at admission.
  A bound on provider usage across keepers must account for local and
  remote estimation errors. A strict provider-spend ceiling would require
  funding the worst-case input before dispatch or enforcing the input
  bound at the provider.
- The restart guarantee holds with the write ordering above. Recording
  settled spend alone leaves a window for a request to reach the provider
  and for a subsequent restart to restore its headroom. §4.5 leaves
  reservation, settlement and share-debit durability implicit. It also
  leaves late-report handling, over-limit settlement and minimum output
  caps unspecified. The model charges reported overruns in full and
  admits subsequent calls against the resulting balance. It retains the
  full reservation for a lost call without later reconciliation.
- A top-up must bind to the issuer's existing balance. §4.5 leaves
  reissuance and share reclamation undefined. Under §5 an offline keeper
  can continue to use an issued token until expiry. Revocation alone
  therefore cannot establish that its share is available to issue again.

### TLC results

Run from this directory with TLC 2.16 and substitute any configuration
from the tables. Generated counts include duplicate states. Distinct counts
in counterexample runs stop at the first violation.

```sh
java -cp /path/to/tla2tools.jar tlc2.TLC -deadlock -workers 1 -seed 1 -fp 0 \
  -config Budgets_ok.cfg Budgets.tla
```

| Configuration                     | Rule changed                                     | Generated | Distinct | Result                          |
| --------------------------------- | ------------------------------------------------ | --------: | -------: | ------------------------------- |
| `Budgets_ok.cfg`                  | —                                                | 2,415,789 |  588,556 | Pass                            |
| `Budgets_bad_nonatomic.cfg`       | Check and reserve in separate steps              |       744 |      325 | Violates `AdmissionSafety`      |
| `Budgets_bad_leaf_only.cfg`       | Charge only the leaf                             |        82 |       46 | Violates `AdmissionSafety`      |
| `Budgets_bad_share.cfg`           | Issue share without debiting issuer              |         2 |        2 | Violates `ShareBacked`          |
| `Budgets_bad_restart.cfg`         | Forget reported spending on restart              |       768 |      394 | Violates `RestartDoesNotRefill` |
| `Budgets_bad_missing_report.cfg`  | Refund a call with no report                     |       135 |       77 | Violates `MissingReportCharged` |
| `Budgets_bad_late_durability.cfg` | Allow dispatch before the reservation is durable |        19 |       14 | Violates `DurableBeforeCall`    |

These checks use the passing protocol rules. The tightness probes negate
the target states so a violation establishes reachability.

| Configuration                  | Generated | Distinct | Violated invariant     |
| ------------------------------ | --------: | -------: | ---------------------- |
| `Budgets_tight_live.cfg`       |    21,207 |    8,335 | `BelowLiveMaximum`     |
| `Budgets_tight_unknown.cfg`    |   401,164 |  130,840 | `BelowUnknownMaximum`  |
| `Budgets_literal_inflight.cfg` |       411 |      221 | `LiteralInFlightBound` |

Remove the generated `states/` directory and any trace files after
running TLC.
