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
| `extend` | May a live lease run longer? Decided through the use flow (spec 005 §4.1), and named so a condition can tell it from a use. | The lease, the new expiry asked for | A new expiry, or a refusal |
| `share` | May this asset go to that pod? | The target pod | A `use` with its own sink class (spec 005 §4.1), not a separate point |
| `administer` | May this actor approve, revoke, enroll or unseal a pod, list approval requests, set policy, or have the keeper sign a budget share (spec 005 §4.5)? | The token chain, the operation and its target | Allow or deny, by scope (spec 005 §4.1). Policy only narrows it |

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

A delegated policy stays in force when the token of the actor that set it ends, until the owner removes it. It
only narrows, so keeping it never widens what the owner approved.

A lease holds no policy text of its own. It records which policies it was issued under, and each redeem is
decided against the policies now in force. This amends spec 003 §6.1 and §5.5.3, which copy the policy into the
lease and evaluate that copy, and agrees with §5.5.7, which already requires the vault policy now in force.

A policy carried in a signed token names its decision point, as a file's does. A token cannot be edited, so an
unnamed one would change meaning when `issue` arrives.

## §3 How policies combine

Every field a policy can declare has one fixed way to join, and every way tightens, except the permission row, which the owner alone can write. That is what lets
the model grow: a new kind of rule says how it joins, and nothing else changes.

| Kind of declaration | Example | Join |
|---|---|---|
| Condition (CEL) | `caller.trustTier <= 2` | All must be true |
| Limit | `maxLeaseSeconds` | The strictest value |
| Requirement (proposed, §6 item 1) | presence, or an approval | The union of all of them |
| Permission | the any-reader mark (spec 003 §4.4) | Counts only in the owner's asset policy |

The floor is evaluated first, then the vault policy, which holds the ceiling: a limit no asset's policy can
exceed. A deny ends the evaluation. Spec 003 §5.5.1 takes step-up only from the floor and the lease, so a requirement field is a proposal. A requirement is not a
condition: the CEL expression stays a yes-or-no answer, as spec 003 §5.5.1 has it.

Conditions are authored in celscript, typed TypeScript that compiles to CEL and declares a non-null result
type (decided 2026-12-17). The keeper evaluates the CEL, so everything here applies to the compiled form.

A **default** (the lifetime used when a request names none) is not a limit. It is a convenience of the asset or
vault policy and can never exceed a limit.

## §4 The first version

**Property.** Every lease on the vault expires exactly the number of seconds the user configured after it was
issued. It can end sooner, by revocation or a keeper restart, and never later.

One configured number for the whole vault, and nothing else:

```
vault:         leaseSeconds = N      (the user sets it)
asset policy:  none
conditions:    none, so every request the floor allows is allowed
limits:        none
requirements:  none
```

The `policy` object in `config.json` optionally carries `leaseSeconds`, an integer from 1 to
31,536,000 inclusive. An absent value selects 3,600 seconds. Unknown fields in `policy` are
configuration errors. The keeper computes the exclusive expiry with checked addition in seconds;
an unrepresentable expiry is refused. The issuance decision reason is `policy-v1-lease-seconds`.
Today the setting is validated when the configuration is loaded but is not yet applied to issued
tokens, whose lifetime still comes from `ttlMinutes`.

The first version is configuration values only. It accepts no user-written condition, in celscript or CEL.

A request names no lifetime. `issue` grants `N`. `use` is the floor, plus the lease being live. This is the full
model with every list empty, so nothing in it has to be undone later.

Later, `N` can become the **default**: a request may then name a lifetime, and one that names none still gets
`N`. The number then also becomes the limit `maxLeaseSeconds = N` (§3), so what the user configured stays true.
Raising the limit is a separate, explicit change. The first version offers no `extend`, since every lease has
the one length.

Two choices keep it from breaking:

1. **`N` is named for what it is, not as a default or a limit.** Today's `defaults.ttlMinutes` can be overridden
   on each call, so it is not this setting.
2. **A condition is named for its point** (`use`, later `issue` and `extend`). A policy with a single unnamed
   expression would change meaning when `issue` arrives: `kind == "sign"` written to restrict use would also
   refuse every lease. A missing condition means no added restriction, which is safe because every release is
   still a `use`. Spec 003's "one CEL expression" becomes the `use` condition.

Any process of the same user can edit the number until the owner can sign it (`policy apply`). It is a
preference the keeper follows, not a guarantee against that user's agents. A lease's expiry is fixed when it is
issued, so a new number applies to leases issued afterwards.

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
   `Decision` in `vaultkeeper-keeper` is already non-exhaustive, but `flow.rs` refuses only on `Deny` and releases
   on anything else. Release must happen only on `Allow`, so a later step-up cannot release material.
6. **The audit record holds a list of policy hashes.** It holds one nullable `policyHash` today, and more than
   one policy decides a request.
7. **A policy document is versioned, and an unknown field is an error** (spec 003 KP3), so an older keeper
   refuses a newer rule instead of ignoring it.

## §6 Still open

| # | Question | Recommendation |
|---|---|---|
| 1 | Where may a policy require an approval, and who is asked? Spec 003 takes step-up only from the floor and the lease, and spec 005 names who may decide but not who is asked. | A requirement field (§3). Design routing with the approval work, not now. |
| 2 | What bounds a secret after it is shared to a pod? Token-carried policies travel with the chain; the sending vault's file policies are not specified to. | Settle with pod vaults: the share carries the sender's effective limits. |
