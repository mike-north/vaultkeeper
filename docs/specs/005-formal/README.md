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
