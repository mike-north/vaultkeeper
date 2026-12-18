# Architecture Spec — Actor tokens and the owner key

Some callers only need a secret put to use. Others need to **operate vaultkeeper itself**: answer an approval,
revoke something, set up a vault somewhere else. This spec says who such a caller is, where its authority comes
from, and what it can never do.

An **actor** is anything that holds a key and acts through vaultkeeper: a person, an agent, a pod, a daemon. An
**actor token** is a signed statement of which operations the holder of one key may perform, on which targets.
All authority starts at an **owner key**.

This spec states a target design. It changes no committed surface artifact. It builds on
[spec 003](003-layer-split.md) (custody, keeper, delivery, the use flow) and
[spec 004](004-change-set-signing.md) (signing key roles, revocation statements).

## §0 Status of each part

**Stated by the owner** (2026-12-16).

| Direction                                                                                                          | Where |
| ------------------------------------------------------------------------------------------------------------------ | ----- |
| An actor token lets its holder perform operations through vaultkeeper. It is not a credential placeholder.         | §2    |
| People, agents, pods and daemons are actors under one model. The only thing that separates them is who supervises. | §1    |
| An agent can be in a supervisory role over other actors. What limits an actor is the scope it was given.           | §1    |
| Authority starts at an owner key, which is a different key from the store key.                                     | §3    |
| The owner's private key stays in a system made to hold it. vaultkeeper asks for a signature and never handles it.  | §3    |
| Human presence is supported and configurable, and never required.                                                  | §3    |
| Sharing limited access with another person works like a remote vault whose daemon holds authority over that vault. | §6    |
| `enroll` is in the first set of scopes. A supervisor enrolls keys within its own permissions.                      | §4.3  |
| That authority only narrows is to be demonstrated with a formal model.                                             | §10   |
| Limits count uses and model tokens. Counts live in memory, and a restarted keeper honors nothing limited.          | §4.4  |
| The keeper is a long-running background daemon, started once with the owner key (2026-12-17).                      | §3.2  |
| Scopes are named `noun:verb` and each names its targets. Only an explicit wildcard reaches the vault (2026-12-17). | §4.1  |
| Issuing tokens belongs to the owner key and is never a scope (2026-12-17).                                         | §4.1  |
| No scope had a policy noun (2026-12-17). Superseded later that day by the row below.                               | §4.1  |
| `policy:write` lets its holder add policy beneath the owner's, and never widen it (2026-12-17).                    | §4.1  |

**Proposed by this spec, not ratified.** Everything else. In particular: what each agreed scope lets its holder do (§4.1),
narrowing (§4.2), the enrollment rules (§4.3), the policy chain (§4.4), metered budgets (§4.5), a second owner key (§3.3), post-quantum as the default here
(§3.4), and every term in §8. Merging this spec accepts them as the design to build against. It does not add
glossary rows to spec 001 §3.3.

**Open.** §9.

## §1 What the design guarantees (NORMATIVE, proposed)

- **AT1. All authority traces to the owner.** Every operation a keeper performs for an actor is backed by an
  unbroken chain of signatures that ends at an owner key the keeper pins.
- **AT2. Authority only narrows.** No token, enrollment or combination of them gives a holder an operation or a
  target that its issuer did not hold.
- **AT3. One model for every actor.** The keeper has no notion of "human" or "agent". It reads keys, scopes and
  the chain. An agent may supervise other actors, including people, when its scope says so.
- **AT4. Supervision is the chain.** An actor's **supervisor** is whoever signed its token. A supervisor can
  end what it issued, and ending a token ends everything signed under it.
- **AT5. vaultkeeper never holds an owner private key.** Neither a keeper nor a client can read it.
- **AT6. No operation requires a person.** Presence is a setting of a key (spec 004 CS8).
- **AT7. Losing state in normal operation never restores authority.** A restart, a crash or an unreadable
  record can remove authority and cannot bring back a token that was ended. Someone who can rewrite the keeper's
  own storage is outside this (§5).

**Supervision is a role, not a kind of actor (principle, stated by the owner).** An agent with high initiative
and high agency is expected to supervise. Whether it may is a question of what scope it was given, never of
whether it is an agent. In this design an actor comes to supervise by enrolling others (§4.3).

## §2 Actor tokens and credential placeholders

|                              | Credential placeholder or lease        | Actor token                                                |
| ---------------------------- | -------------------------------------- | ---------------------------------------------------------- |
| Lets the holder              | Have one secret put to use             | Perform an operation on vaultkeeper                        |
| Decided by                   | Policy over the attempt (spec 003 §5)  | The token chain, then policy                               |
| Bound to                     | A record in one keeper                 | The holder's public key                                    |
| Verified                     | By lookup in the keeper that issued it | By signature, by a keeper it names that pins the owner key |
| Can give authority to others | No                                     | Only by enrollment (§4.3)                                  |

Holding an actor token releases no secret by itself. Under a token, only `secret:read` and `secret:share`
(§4.1) release material, and each release goes through the use flow and policy like any other. A `use` scope (§4.4) lets the holder ask for a placeholder, and
what that placeholder does still goes through the use flow like any other caller's.

## §3 The owner key

### 3.1 What it is for

The owner key is a **signing key**. It signs actor tokens, and it decrypts nothing. It is used rarely: to
issue a token, to start a daemon's authority, and to change what an actor may do.

It is not the **store key** (spec 001, store key unlock), which only encrypts the file store at rest. So a
stolen owner key does not open a store, and an open store gives nobody authority.

### 3.2 Custody

- The private half lives in a backend that signs without releasing it: the Secure Enclave, a YubiKey,
  1Password, or the login keychain with a non-extractable key. vaultkeeper passes the bytes to be signed and
  gets a signature back (spec 003 CU3).
- These backends differ in strength, and vaultkeeper reports which one signed rather than treating them as
  equal. A hardware key cannot be copied. A key in 1Password can be exported by someone who controls the
  1Password account. A login keychain key is protected only as well as the user's session.
- Every signature in this spec, by an owner, a holder or a keeper, covers a statement that names its own type,
  so a signature made for one purpose cannot be replayed as another.

**Starting a daemon.** The keeper is a long-running background daemon that the owner authorizes once; the
CLI starts it (spec 003 §6.3). It starts with no authority. It makes its own key pair once, keeps it across restarts, and
the owner signs a token for that public key. The daemon holds only what the token says, and the owner private
key never reaches it. Unlocking the daemon's store is a separate step.

### 3.3 More than one owner key (proposed)

A keeper pins a list of owner public keys. Losing the only owner key would leave no way to issue or change
authority, so a deployment should pin a second key, held in a different device, or set up a recovery path
before it needs one.

Whoever can edit a keeper's pinned list controls that keeper. Where the keeper and its actors run as the same
user, that protection is only as strong as the account. A keeper under its own user or in its own container
protects the list from its actors.

### 3.4 Signing suite

The default suite is ML-DSA, following spec 003 §7 and spec 004. A classical suite is used only when the person
creating the key names it. This matters here because not every place that can hold a non-exportable key can
hold an ML-DSA one: as of 2026-12-16 the 1Password SSH agent documents only Ed25519 and RSA. Which backends can
offer ML-DSA is a backend capability, to be checked when the work starts.

## §4 The token

A token is a signed statement (a compact JWS) with: a version, the issuer's key id, the holder's public
key and suite, the scopes, an expiry, and the id of the token it was issued under, if any. An owner token also
names the **keepers it is for**, by their public keys. Where they apply it carries a policy (§4.4), a limit and
instance id (§4.4), and the keeper keys trusted to sign shares (§4.5). A token's **id** is the digest of its
signing input, without the signature, so one id can never name two statements. Parent links, endings and accounting all rely on that.

It is **not a bearer credential**. Every request is signed by the holder's key over the keeper's public key,
the token id, the operation, its target and a fresh value from that keeper, so a copied token is useless without the private key.

A keeper allows an operation only when all of these hold: the chain verifies to a pinned owner key, the owner
token at the root names this keeper, every link
is unexpired and not ended, the scope names this operation and this target, the request is signed by the holder,
and policy does not deny it. Anything unknown or unverifiable is a deny (spec 003 KP3).

### 4.1 Scopes

A scope is a `noun:verb` operation **and the targets it applies to** (decided 2026-12-17). A target names secrets, pods or actors. A scope that reaches the whole vault says so with an explicit wildcard. An empty or missing
target reaches nothing.

These scopes are agreed (2026-12-17). Which of them ship first is open (§9).

| Scope                     | Lets the holder                                  | Target                       |
| ------------------------- | ------------------------------------------------ | ---------------------------- |
| `approval-request:list`   | See pending approval requests                    | Secrets or pods they concern |
| `approval-request:decide` | Approve or refuse them                           | Secrets or pods they concern |
| `lease:revoke`            | End leases                                       | Secrets leased, or pods      |
| `lease:extend`            | Extend leases                                    | Secrets leased, or pods      |
| `pod:register`            | Enroll a pod keeper's key                        | Named pods                   |
| `pod:unseal`              | Unlock a pod keeper's vault                      | Named pods                   |
| `secret:share`            | Send named secrets to a named pod                | Named secrets and pods       |
| `secret:read`             | Read named secrets, subject to policy            | Named secrets                |
| `policy:write`            | Set policy beneath the owner's (spec 003 §5.5.8) | Named secrets and actors     |

Rules this spec proposes for them:

- `pod:register` is an enrollment under §4.3. It never adds a keeper to an owner token's keeper list or to the
  keys trusted to sign shares, which only the owner does (§4.5).
- `lease:extend` is a new decision through the use flow under the keeper's current policy, with every
  obligation of issue, presence included. It applies only to a live lease, never adds uses or budget, never passes the extender's own token expiry or a lease-length limit in force (spec 003 §5.5.7), and is recorded (spec 003 KP4).
- `secret:share` sends only to a pod keeper whose key an owner token names as a keeper for that pod. A key added
  by `pod:register` alone never qualifies. The share has its own `sink` class, so policy can restrict it.
- `secret:read` and `secret:share` are uses through the use flow. The chain rules of §4.4 apply, and a metered
  link refuses them (§4.5).

**Issuing tokens belongs to the owner key and is never a scope.** `policy:write` (decided later on 2026-12-17)
lets its holder add policy beneath the owner's for the named secrets and the actors that report to it. It never
changes the vault policy or a policy the owner signed. Those are the owner's `policy apply` (spec 003 §5.5.6).

A scope never changes what a signing key may sign: an approval key and a revocation key keep their single
roles (spec 004 CS7). Creating or removing a pod is not a vaultkeeper operation and no scope covers it.

Two earlier parts of this spec have no agreed name yet, and stay as described until they do: adding a key
under an actor (`enroll`, §4.3) and asking for a placeholder for a secret the holder never sees (`use`, §4.4).
Neither has a home for approving change sets (spec 004) or asking for revocation statements (§9).

### 4.2 Narrowing (proposed)

A token may be issued with any subset of the issuer's operations, targets and lifetime, and nothing more
(AT2). The keeper checks this at every link when it verifies, not only when the token is made.

Only an owner key issues tokens.

### 4.3 Enrolling a key

`enroll` lets an actor add another key under itself. It is how an agent comes to supervise others. A key that
can add keys could otherwise give itself approval power, so it is bound by these rules (proposed):

1. An enrollment names one parent, the enroller's own token. Its scopes, targets and expiry come from that one
   parent, never from several tokens the enroller holds, and the parent itself holds `enroll`.
2. It never gets `enroll`, so it cannot add further keys.
3. It never gets the power to issue tokens.
4. It expires no later than its parent, and ends when the parent ends.
5. The keeper checks rules 1 to 4 when the key is used. Anyone can sign an over-wide enrollment, and it has no
   effect.

An enrollment therefore never raises anyone's authority. Giving a key more than its enroller holds stays an
owner action. Supervision is one level deep below a token the owner issued. The model shows that deeper chains narrow just as well (§10).
Whether to allow them is open (§9).

### 4.4 Using a secret through a chain

A supervisor sets policy for the actors it supervises without ever seeing the secret. It holds authority over a
secret **reference**, a name, and passes on a narrower `use` of that reference. Placeholders do not nest: a
sub-agent's placeholder refers directly to the reference, and the keeper keeps the chain with it.

- **Every policy applies.** The owner's token and each enrollment may carry a policy (spec 003 §5.5, the same
  4 KB limit each). These travel inside signed statements; the keeper's own policy is in files that the owner
  approves (spec 003 §5.5.6). The keeper allows a use only if every policy on the chain allows it, as well as its own
  floor. A supervisor may write a looser policy than its parent's; it changes nothing.
- **Every limit is charged.** One use counts against the use limit of every link, reserved in one atomic step
  (spec 003 §5.2; separate keepers, §4.5). Intersecting policies alone would not do this: five sub-agents could each spend the whole of
  their supervisor's limit.
- **A limit does not outlive its count.** The keeper holds every count in memory, like leases (spec 003 §6.2),
  and writes none of them to disk. Each start of a keeper draws a new random instance id. A token or enrollment
  that carries a limit names one instance id. A keeper with any other id refuses it, and everything issued under
  it, unless a share that names that keeper's own instance stands for it (§4.5). So after a restart nothing limited is honored until the owner or a supervisor issues it again,
  and restarting never refills a limit. A use limit is exact. A token budget can be passed by the
  bounded overshoot of §4.5.
- **Checked again at use.** Resolving a placeholder checks the whole chain again (spec 003 §5.2 rule 2).
- **Policies see the actual caller.** Each policy on the chain is evaluated against the sub-agent's attempt, so
  a parent policy that names one executable also refuses the sub-agents it did not foresee.

### 4.5 Metered budgets

A use limit is one kind of **budget**: an amount in a unit that a link may spend. Other units are model tokens
and, later, money. An owner can say "up to 1,000,000 tokens, and come back for more".

- **Charged at every link**, like a use limit (§4.4). Where links are served by one keeper, the charge is one
  atomic step.
- **A separate keeper gets a share.** A pod's keeper cannot charge its parent's counter while it runs alone. So
  the keeper that holds the parent's counts sets an amount aside from every limited link above the pod's
  statement, and signs a **share**, a statement type of its own: that statement's id, the amount and the pod keeper's
  instance id. It does so only on a request signed by the statement's signer, and after checking the whole chain as for a use. A
  holder cannot ask, so it cannot lock away a supervisor's budget. The pod's keeper accepts shares only from a keeper key that the **owner** signed into the pod
  keeper's token (§3.2). No scope can add one, so every budget a keeper honors traces to the owner. A signature by a holder alone moves no budget,
  so without a share the pod's keeper refuses a limited chain that names another instance.
  - A share stands in for a parent's counts and instance id, never for being named: the owner token at the root
    still names the pod's keeper (§4), and a keeper signs no share for one it does not name.
  - Under a share, the pod's keeper checks the signature, scope, expiry, ending and policy of every link above,
    and counts against the share instead of those links' limits. It counts each share once.
  - A share outlives a restart of the keeper that signed it, until the statement expires or is ended. Its amount
    was already set aside, so this refills nothing.
  - A restarted pod keeper refuses the share, and the amount is not returned.
- **No spending is recorded on disk.** A restarted keeper honors none of its limited tokens, enrollments or shares (§4.4), so there is no
  balance to recover.
- **Metered units need proxied delivery**, where the keeper makes the call to the provider itself and reads the
  usage the provider reports, including at the end of a streamed response. A caller that holds the secret, or
  calls the provider directly, cannot be metered, so a metered budget refuses every other sink.
- **Every other way to the API is walled off** (precondition, stated by the owner). The main wall is that only
  keepers hold the real key, so a metered actor has nothing to call with. A budget says nothing about calls made
  with a key the actor got some other way. Blocking network egress, as a pod can, is the environment's job:
  vaultkeeper does not change host or network settings.
- **Reserve, then settle.** Before a call the keeper reserves its estimate of the input plus the output cap, and
  lowers the request's output cap (`max_tokens` or the provider's equivalent) to what remains. Afterwards it
  charges the reported usage and returns the rest. A call with no usage report is charged its whole
  reservation.
- **Overshoot is bounded, not zero.** The output cap does not limit input. Spending can exceed a limit by at
  most the largest input underestimate, times the calls that can be in flight at once plus the dispatched calls
  that never reported. It does not fall back when those calls end. A strict ceiling needs the worst-case input
  reserved before the call, or a provider that enforces an input bound.
- **Running out is a refusal** with its own reason code. The holder asks its supervisor for more, and the
  supervisor asks its own supervisor or the owner when it has no more to pass on. A top-up is a new token or
  enrollment, checked like any other, so it cannot give more than the issuer has.

## §5 Ending a token

The owner or the token's supervisor ends a token by id. An earlier draft also let a scope holder do it, and
none of the agreed scopes (§4.1) covers that (§9). A keeper
records ended ids on disk until the token would have expired. An ending is acknowledged only once it is on
disk. A keeper does not start if the record it expects is
unreadable (AT7).

That record does not protect against someone who can delete it or put an older copy back: an ended token that
has not expired would work again. Short expiry bounds this. Whether a keeper must detect it is open (§9).

A keeper that cannot be reached does not learn of an ending. Its exposure is bounded by the token's expiry, so
tokens for remote keepers are short-lived and renewed.

## §6 Shared and remote vaults

Giving a co-developer on the same machine limited access is not a permission inside the main vault. It is a
**second vault** holding only what they should have, served by a keeper that holds a token over that vault and
no other. Their actor token names their key, and names that keeper and no other,
so the main keeper refuses it. The main vault's store key is never given to that
keeper, so no error in scope checking can reach the main vault.

A pod is the same shape: a keeper elsewhere, a vault of its own, and a token that covers only that.

## §7 What this does not protect against

- Someone who can rewrite a keeper's pinned owner keys, or root on its host.
- A holder using its authority badly within its scope. Scope, expiry and policy limit the damage.
- A compromised machine asking the owner to sign something other than what it shows. A signing device with no
  display cannot prevent this (spec 004 §4.3).

## §8 Vocabulary (proposed)

| Term            | Meaning                                                                                       |
| --------------- | --------------------------------------------------------------------------------------------- |
| **actor**       | Anything that holds a key and acts through vaultkeeper.                                       |
| **actor token** | The signed statement of what one actor may do. Distinct from the lease **token** of spec 001. |
| **owner key**   | A pinned signing key that all authority traces to.                                            |
| **scope**       | One operation and the targets it applies to.                                                  |
| **supervisor**  | The actor that signed another actor's token or enrollment.                                    |
| **enroll**      | Add a key under an actor, with no more than that actor holds.                                 |

This spec uses "issue" and does not use "grant" or "mint", which spec 001 §3.3 bans.

## §9 Open questions (owner)

| #   | Question                                                                                                                                                                    | Recommendation                                                                                                                                                      |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | Which agreed scopes ship first (§4.1)?                                                                                                                                      | `enroll` (already in the first set), then `approval-request:*`.                                                                                                     |
| 2   | May an enrolled key enroll further, with every other rule unchanged? A lead agent that runs workers which run their own helpers needs it.                                   | Yes. The model shows authority still only narrows.                                                                                                                  |
| 3   | May either owner key remove the other? If so, one stolen key can lock out the real owner.                                                                                   | Removing an owner key needs a second owner key or the recovery path.                                                                                                |
| 4   | Second owner key or recovery path?                                                                                                                                          | A second hardware key, kept elsewhere.                                                                                                                              |
| 5   | Is a classical suite acceptable for an owner key where no ML-DSA holder exists yet?                                                                                         | Yes, when named at creation, as spec 004 allows for approval keys.                                                                                                  |
| 6   | Should signing a daemon's token also unlock its store, so starting it is one act?                                                                                           | No. Keep authority and unlock apart.                                                                                                                                |
| 7   | How long may a token for a remote keeper live before renewal?                                                                                                               | Hours to days, set per token.                                                                                                                                       |
| 8   | A policy document approved for a pod keeper (spec 003 §5.5.6) says what secrets may be used, and an actor token says what may be done. Is one owner key the signer of both? | Yes, as two statement types.                                                                                                                                        |
| 9   | Must a keeper detect that its record of ended tokens was deleted or rolled back?                                                                                            | Not in the first build. Keep expiry short.                                                                                                                          |
| 10  | Which units come first? Money needs a price table that goes stale.                                                                                                          | Uses and model tokens.                                                                                                                                              |
| 11  | When a remote keeper's token ends, can its unspent share be issued again? It can keep spending until it expires.                                                            | Not until expiry, and only from a report it signed.                                                                                                                 |
| 12  | What are the `noun:verb` names, if any, for `enroll`, `use`, approving change sets, asking for revocation statements and ending a token (§4.1, §5)?                         | Name each before the token API is built.                                                                                                                            |
| 13  | Who holds a pod's store key, and how is `pod:unseal` decided while the pod's approved-policy record is in the locked vault?                                                 | The sending keeper releases it as a use under its own policy.                                                                                                       |
| 14  | When the token of a `policy:write` holder ends, do the policies it set stay? AT4 ends what was signed under a token, and removing them widens back to the owner's policies. | Keep them, as a stated exception to AT4, since keeping only narrows: a keeper applies an accepted delegated policy until the owner removes it, after a restart too. |

## §10 Verification

A TLA+ model in [`005-formal/`](005-formal/README.md) checks that authority only narrows (AT1, AT2): no chain of
tokens and enrollments, however signed, gets a key an operation, target, policy or number of uses beyond what
the owner issued. Configurations that break a keeper rule on purpose fail; the model's README lists them. The model
checks bounded sizes; its README gives the argument for longer chains. It predates the `noun:verb` scopes of
§4.1 and does not cover `lease:extend`, `secret:read` or `pod:unseal`. Loss of an owner key (§3.3) is not modeled yet, and neither is a provider's usage report being wrong. A second model in the same folder checks the accounting
of §4.5: reserving, settling, set-aside shares, restart and the overshoot bound.
