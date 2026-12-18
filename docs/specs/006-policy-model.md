# Policy domain model, and the smallest first version of it

**Status: proposal. Nothing here is decided, and merging it decides nothing.** It builds on spec 003 §5 and §6,
on §5.5.7 and §5.5.8 as proposed for spec 003 (vault ceiling and delegated policy), and on spec 005 §4.

**Property sought.** A policy written for the first version means the same thing in every later version, and a
later version adds rules without changing how an earlier one is read.

## §1 Decision points

A **decision point** is a moment at which the keeper answers yes or no. All of them are one function: what is
known about the request, plus the policies in force, gives a decision.

| Point | Question | Inputs beyond caller, actor, asset and time | Output |
|---|---|---|---|
| `issue` | May this caller hold a lease, for how long and how many uses? | Requested lifetime and uses | A lease with its expiry and limits, or a refusal |
| `use` | May this one release or signature happen? | Operation, sink, the fetch, command or payload, the lease if any | Allow with obligations, step-up, or deny |
| `extend` | May a live lease run longer? | The lease, the new expiry asked for | A new expiry, or a refusal |
| `share` | May this asset go to that pod? | The target pod | A `use` with its own sink class (spec 005 §4.1), not a separate point |
| `administer` | May this actor approve, revoke or set policy? | The token chain, the operation and its target | Allow or deny, by scope (spec 005 §4.1). Policy only narrows it |

Approval is not a point. It is something a decision can require: the answer is "step-up", and the approval
becomes evidence for deciding the same request again (spec 003 §5 step 4).

Renewal is three different things, and only one is `extend`:

- **`extend`** lengthens a live lease (`lease:extend`).
- **A new lease** after one ends is a new `issue`.
- **A longer-lived actor token** is a new enrollment, a signed statement and not a lease (spec 005 §4.3).

## §2 What binds to what

| Policy | Binds to | Who writes it |
|---|---|---|
| Floor | Everything. Built in, not configurable | The product |
| Vault policy | The vault: every asset and actor | The owner |
| Asset policy | One secret or signing key. There is no policy for a set | The owner |
| Delegated policy | Named assets, for named actors and everyone under them | A holder of `policy:write` |
| Token-carried policy | Every request whose chain includes that token | Whoever signed the statement |

A lease has no policy of its own. It records which policies it was issued under, and each redeem is decided
again.

## §3 How policies combine

Every field a policy can declare has one fixed way to join, and every way can only tighten. That is what lets
the model grow: a new kind of rule says how it joins, and nothing else changes.

| Kind of declaration | Example | Join |
|---|---|---|
| Condition (CEL) | `caller.trustTier <= 2` | All must be true |
| Limit | `maxLeaseSeconds` | The strictest value |
| Requirement | presence, or an approval | The union of all of them |
| Permission | the any-reader mark (spec 003 §4.4) | Counts only in the owner's asset policy |

The floor is evaluated first, then the vault policy. A deny ends the evaluation. A requirement is not a
condition: the CEL expression stays a yes-or-no answer, as spec 003 §5.5.1 has it.

Conditions are authored in celscript, typed TypeScript that compiles to CEL and declares a non-null result
type (decided 2026-12-17). The keeper evaluates the CEL, so everything here applies to the compiled form.

A **default** (the lifetime used when a request names none) is not a limit. It is a convenience of the asset or
vault policy and can never exceed a limit.

## §4 The first version

**Property.** No lease on the vault outlives `N`, whatever its caller asks for. It holds against requests, not
against someone who can edit the setting (below).

One vault policy with one limit, and nothing else:

```
vault policy:  maxLeaseSeconds = N
asset policy:  none
conditions:    none, so every request the floor allows is allowed
requirements:  none
```

`issue` grants `min(requested or N, N)`. `use` is the floor, plus the lease being live. This is the full model
with every other list empty, so nothing in it has to be undone later.

Two choices keep it from breaking:

1. **`N` is a limit, not a default.** Today `defaults.ttlMinutes` is a default that any caller can exceed. A
   vault-wide fixed duration must not reuse that name or that meaning.
2. **A condition is named for its point** (`use`, later `issue` and `extend`). A policy with a single unnamed
   expression would change meaning when `issue` arrives: `kind == "sign"` written to restrict use would also
   refuse every lease. A missing condition means no added restriction, which is safe because every release is
   still a `use`. Spec 003's "one CEL expression" becomes the `use` condition.

Until `policy apply` exists, the value is a setting that any process of the same user can edit. It is then a
preference the keeper follows, not a guarantee against that user's agents.

## §5 What the layer split should leave in place

These are shapes, not features. None adds behaviour before the first version.

1. **One place resolves policy.** The keeper asks a single function for the effective limits, requirements and
   conditions of a request. No layer above reads a lifetime from configuration or computes an expiry.
2. **The request names its decision point** alongside its operation, and carries an optional actor.
3. **A caller asks, and the keeper grants.** Issuance returns the expiry and limits actually granted, which may
   be less than asked.
4. **A lease records `issuedAt`, `expiresAt` and the hashes of the policies it was issued under**, and redeem
   goes through the decision again. A lifetime limit counts from first issue.
5. **The decision type can grow.** It is allow with a list of obligations, deny with a reason, or step-up.
   `Decision` in `vaultkeeper-keeper` is already non-exhaustive; callers must treat anything unknown as a
   refusal.
6. **The audit record holds a list of policy hashes.** It holds one nullable `policyHash` today, and more than
   one policy decides a request.
7. **A policy document is versioned, and an unknown field is an error** (spec 003 KP3), so an older keeper
   refuses a newer rule instead of ignoring it.

## §6 Still open

| # | Question | Recommendation |
|---|---|---|
| 1 | Is the first vault-wide lifetime a hard limit or an overridable default? | A hard limit (§4). |
| 2 | Does a request for longer than the limit get the limit, or a refusal? | The limit, with the granted expiry returned. |
| 3 | Where may a policy require an approval, and who is asked? Spec 003 takes step-up only from the floor and the lease, and spec 005 names who may decide but not who is asked. | A requirement field (§3). Design routing with the approval work, not now. |
| 4 | What bounds a secret after it is shared to a pod? Token-carried policies travel with the chain; the sending vault's file policies are not specified to. | Settle with pod vaults: the share carries the sender's effective limits. |
