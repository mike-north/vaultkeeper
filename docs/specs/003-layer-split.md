# Architecture Spec — Layer Split: custody, keeper, delivery

vaultkeeper is three layers, and each one makes a single promise about who receives protected material.
**Custody** holds material in a backend the user already owns. The **keeper** decides, remembers and records
every use. **Delivery** puts material where it is needed without handing it to the caller.

This spec states the target design and the rules an implementation is held to. It changes no committed surface
artifact by itself. Each step in §8 that changes a surface carries its own update to spec 001, as §3.5 of that
spec requires.

## §0 Status of each part

A reader must be able to tell a decision from a proposal, so every part of this spec is in exactly one of
three states.

**Decided by the owner.** These are settled and this spec only records them.

| Decision | Date | Where |
|---|---|---|
| The layers are named custody, keeper and delivery. | 2026-12-15 | §1, spec 001 §3.3.3 r.1 |
| There is one kind of lease: a record held by the running keeper. Sealed JWE leases and the vault key are retired. | 2026-12-14 | §6 |
| A signing key declares its signing suite. The default is post-quantum, and a verifier pins the key and its suite. | 2026-12-14 | §7 |
| Policy is a CEL expression that sees whatever is known about an attempt and answers allow or deny. | 2026-12-16 | §5.5.1, §5.5.2 |
| For the crawl stage the policy is embedded in the signed token (a JWS). There is no policy database and no lookup by reference; those are revisited for later stages. | 2026-12-16 | §5.5.3, §5.5.4 |
| An embedded policy is at most 4 KB. A larger one is a hard error at configuration time and is not accepted. | 2026-12-16 | §5.5.3 |

**Proposed by this spec.** The building blocks and invariants (§2 to §4), the use flow and obligations (§5), the
reason codes (§5.3), the field names of the attempt context (§5.5.2), the target layout and order of work (§8),
and every term in §9 that is marked proposed.
Merging this spec accepts them as the design to build against. It does not ratify the proposed terms as
glossary entries; that stays an owner edit of spec 001 §3.3.

**Open.** Listed in §10. Nothing in §1 to §8 depends on how they are answered, except where a section says so.
One open item is a conflict between two owner decisions and is called out where it arises: the token that
carries a policy (§5.5.3, 2026-12-16) against the lease as a record with an opaque token (§6, 2026-12-14). It
is stated in §5.5.5 and is not resolved by this spec.

## §1 The three layers (NORMATIVE)

The layers differ in one thing a caller can test: who receives the material, and what has to be true first.

| Layer | Promise | Returns material to | Only after |
|---|---|---|---|
| **Custody** | Holds material in a backend and operates on it. | Whoever calls it. | Nothing. Custody is a mechanism and makes no decision. |
| **Keeper** | Decides, remembers and records every use. | Trusted code that embeds the keeper. | A recorded decision whose obligations held. |
| **Delivery** | Puts material into a sink for a caller that never receives it. | Nobody. Material goes to a sink. | A recorded decision, made on behalf of a caller that is not trusted. |

**Dependency rule.** Delivery depends on the keeper. The keeper depends on custody. No layer is skipped and
nothing points the other way. The rule is enforced by crate and package dependencies (§8.1), not by
convention: delivery cannot name a backend type, and the keeper has no method that returns one of the
backends it was given.

**What each layer is for.**

- A program that only needs to keep a value in the operating system's credential store, or to sign with a key
  it cannot extract, uses custody alone. It gets no policy, no leases and no audit trail, and it is told so.
- A program that is trusted with the material but must account for each use embeds the keeper.
- A program that should never hold the material, such as an agent or a tool server, is served by delivery.

"Governed" below means a deployment where a keeper is present. In a governed deployment every custody call is
made by the keeper (KP1).

## §2 Custody

### 2.1 Building blocks

| Building block | Kind | Holds |
|---|---|---|
| Backend | Entity | One configured instance: its descriptor, and capabilities probed on each call. |
| Asset reference | Value | Backend, kind (secret or signing key), name, and an optional native reference such as `op://Infra/github/token`. |
| Secret value | Value | Zeroizing bytes. Never a string. |
| Signing key | Entity | Name, signing suite (§7), public key, and custody facts: when the device demands presence, and its attestation chain when it has one (spec 002). |
| Outcome | Value | Revealed, signed or written, with a version where the backend has one, and with evidence. |
| Evidence | Value | Method, time, the party that vouches (spec 002 `vouchedBy`), and whether the action was forced for this call alone (spec 002 `perApprovalAction`). |

### 2.2 Invariants

- **CU1.** Material rests only in its backend. Custody keeps no copy and no cache.
- **CU2.** Capabilities come from the configured instance on each call. A backend that cannot be probed claims
  none.
- **CU3.** A signing key has no reveal operation. Its private half never crosses the backend trait.
- **CU4.** Evidence is reported only for an action that this call forced. An unlocked vault, a cached touch or a
  reused authentication context is never reported as presence.

### 2.3 Ports

Custody's only port to the machine is a backend host: files, a lock for the file backend, and running a helper
tool such as `security` or `ykman`. Custody makes no network request and shows no prompt of its own.

## §3 Keeper

### 3.1 Building blocks

| Building block | Kind | Holds |
|---|---|---|
| Request | Value | Who asks, which asset and operation, which sink, the evidence offered, and the time. |
| Decision | Value | Allow with obligations, deny, or step-up with the evidence it would accept. Always a reason code (§5.3). |
| Policy | Value | Tiers joined by severity: the native floor, the baseline, and narrowing supplied with the request. A tier other than the floor is a CEL expression over the attempt context (§5.5). |
| Lease | Aggregate | Scope, holder binding, expiry, budget (limit, reserved, spent), evidence at issue, status (§6). |
| Pin set | Aggregate | Approved hashes for each executable. A first use is recorded only after the operation succeeds. |
| Approval request | Aggregate | Nonce, request digest, expiry, status. |
| Authorization | Value | Proof that a decision allowed one request. It cannot be constructed outside the keeper and is consumed by exactly one custody call. |
| Audit record | Event | Request digest, decision, reason, policy hash, evidence summary, outcome. Never material. |

### 3.2 Invariants

- **KP1.** Every custody call in a governed deployment carries an authorization. The governed backend wrapper
  is the only caller of custody and takes the authorization by value, so the type system enforces this.
- **KP2.** Joining a policy can only move a decision toward deny. Severity is deny, then step-up, then allow.
  The floor is joined first and cannot be configured away.
- **KP3.** Any error, timeout, unknown value or unverifiable artifact is a deny with reason `policy-error`.
- **KP4.** Every decision is recorded before a backend is called, and every release is recorded before
  material leaves the keeper. A deny is recorded too.

The lease invariants K1 to K4 and the approval invariants A1 and A2 are in §6.4 and §5.4.

### 3.3 Ports

A clock, a policy source, a ledger that this keeper alone writes, local presence, a remote approver and an
audit sink.

## §4 Delivery

### 4.1 Building blocks

| Building block | Kind | Holds |
|---|---|---|
| Profile | Aggregate | Named entries: variable, source, materialization, requirements. Names and requirements only, never values. |
| Environment | Value | The resolved result of a profile at launch (spec 001 §3.3.1 r.8). Never stored. |
| Sink | Value | Where material goes: a child's environment, an outbound request, a signature, or the caller itself when policy permits. |
| Client session | Entity | One connected caller, identified by what its channel can prove. |

### 4.2 Invariants

- **DL1.** Material goes only to the sink the decision named. Anything returned to the caller is redacted.
- **DL2.** A launch resolves every entry or none.
- **DL3.** Delivery holds material for one delivery and zeroes it afterwards.

### 4.3 Ports

A process spawner, an HTTP client that refuses redirects, and a transport for client sessions.

## §5 The use flow (NORMATIVE)

A **use** is one release of secret material or one signature. Every use, in every deployment shape, goes
through the same nine steps, implemented once in the keeper.

| # | Step | Who | What happens |
|---|---|---|---|
| 1 | Request | Delivery, or the embedding code | Builds a request: the caller (executable hash, trust tier, user), the operation, the asset, the sink, and for a signature the digest of the payload. |
| 2 | Evidence | Keeper | Collects what it already knows: a lease record if a token was presented, recent presence, the pin set entry, the use counts. |
| 3 | Decision | Keeper, as a pure function | Evaluates floor, baseline and narrowing and joins them by severity (KP2). The result is a decision, a reason code and a list of obligations. |
| 4 | Step-up | Keeper | Only when the decision was step-up. The keeper asks a person, locally or through a remote approver. The approval is bound to the digest of this request and is usable once (§5.4). It becomes evidence and the decision is evaluated one more time. |
| 5 | Reserve | Keeper | Checks the budget and reserves one use in a single atomic step, then writes a `reserved` audit record. |
| 6 | Fetch | Custody | The keeper calls the backend with the obligations attached. The backend returns the material or a signature, with evidence of what it enforced. |
| 7 | Recheck | Keeper | Confirms the lease was not ended while the backend was working. If it was, the material is zeroed and the use is voided. |
| 8 | Release | Keeper, then delivery | Hands the material to the sink, or returns it to the embedding code. Writes a `released` audit record that names the secret version. |
| 9 | Settle | Keeper | If the backend yielded nothing, the reservation is refunded. If the backend yielded and the release then failed, the use stays spent. |

### 5.1 Obligations

An allow is often "allow, provided that". The proviso is a short, closed list that travels with the decision.

| Obligation | Who must satisfy it | How it is checked |
|---|---|---|
| `presence` | The backend | Before the call, the keeper checks that the backend can force presence (a capability, CU2). After the call, it checks the evidence that the backend did (CU4). A backend that cannot prove it fails the use. |
| `budget` | The keeper | Step 5. One use is reserved before the backend is called. |
| `sink` | Delivery | Material may go only to the class of sink the decision named, for example a child's environment and never standard output. |

Recording is not an obligation, because it is never optional (KP4).

### 5.2 Three rules the models forced

Each of these is a place where the obvious implementation is wrong, and each is a failing configuration in
the lease model (§11).

1. **Check and reserve are one step.** If two uses can both check the budget before either reserves, a lease
   with a limit of two can be used three times.
2. **Recheck before release.** A backend call can take seconds while it waits for a touch. A revoke that lands
   in that window must win.
3. **A use is spent when material leaves the backend, not when delivery succeeds.** Otherwise a caller can read
   the material, make the delivery fail on purpose and keep its budget. A refund is safe only when the backend
   yielded nothing.

### 5.3 Reason codes

Every refusal carries exactly one reason code from a closed set. A consumer must treat an unrecognised code as
a refusal. The initial set:

`not-configured`, `backend-unavailable`, `not-found`, `caller-unknown`, `caller-changed`, `policy-denied`,
`approval-refused`, `approval-unavailable`, `approval-expired`, `presence-unavailable`,
`presence-not-proven`, `lease-ended`, `sink-not-allowed`, `policy-error`.

A reason code names what was refused and never includes material.

### 5.4 Step-up approvals

- **A1. What you see is what is done.** The operation performed is the one the approver was shown. An approval
  is bound to the digest of the request it answers.
- **A2. No replay.** One approval authorises one operation.

### 5.5 Policy: CEL over the attempt context (owner direction 2026-12-16, crawl stage)

An **attempt** is one request for a use, whether or not it ends up allowed. Step 1 of the flow builds it.

#### 5.5.1 What a policy is

- A policy is one CEL expression that evaluates to a boolean. `true` means this tier allows the attempt.
  `false` is a deny with reason `policy-denied`.
- A policy answers allow or deny only. Step-up (step 4) comes from the floor and from requirements the lease
  itself carries, such as presence on each use. It does not come from the expression.
- The result is joined with the floor by severity (KP2). A policy cannot allow what the floor denies.
- Evaluation is pure. It reads the attempt context and nothing else: no file, no network, no environment, and
  no clock other than the `now` it is given.
- Evaluation is bounded by a cost budget that does not depend on a wall clock, so the native engine and the
  wasm engine reach the same answer for the same input.
- An evaluation error, a result that is not a boolean, a reference to a field that is absent, or an exceeded
  cost budget is a deny with reason `policy-error` (KP3). A policy never fails open.
- A policy is checked when it is written down, not first when it is used. An expression that does not parse or
  does not type-check against the context is a hard error at configuration time.

#### 5.5.2 The attempt context

The rule is that **whatever the keeper knows about the attempt is visible to the policy, and nothing the
keeper must protect is.** Every fact used to build the request (§5 step 1) and collected as evidence (step 2)
is in the context. Material never is.

| Field | Present for | Holds |
|---|---|---|
| `contextVersion` | All | The version of this shape. A policy written for a version the engine does not know is refused. |
| `kind` | All | `fetch`, `exec`, `reveal` or `sign`. |
| `now` | All | The keeper's clock at step 3. |
| `caller` | All | `exeHash`, `exePath`, `trustTier`, `user`. What the keeper established about who is asking. |
| `asset` | All | `backend`, `kind` (secret or signing key), `name`. |
| `sink` | All | The class of sink the material is headed for. |
| `lease` | When a token was presented | `issuedAt`, `expiresAt`, `ageSeconds`, and `uses` where the keeper counts them. |
| `presence` | When there is presence evidence | `method`, `at`, `vouchedBy`, `perApprovalAction` (spec 002). |
| `fetch` | A delegated fetch | `method`, `scheme`, `host`, `port`, `path`, and the names of the query parameters and headers. |
| `exec` | A delegated command, or a command launched by `run` | `program`, `args`, `cwd`. |
| `sign` | A signature | `payloadDigest`, and `payloadFormat` when the keeper recognises the payload. |

Rules for the context:

- **No material.** The context holds the request as it stands before any placeholder is substituted. A
  `{{secret}}` placeholder appears as the placeholder. Header values, query values and request bodies are not
  in the context.
- **Absent means absent.** A field that does not apply to this attempt is not present, and a policy tests for
  it with `has()`. Reading an absent field is an error and therefore a deny.
- **Additive.** A new field is added without a new `contextVersion`. Removing or changing the meaning of a
  field needs one.
- **Recorded.** The audit record (§3.1) carries a digest of the context that was evaluated and the digest of
  the policy, so a decision can be re-checked later without storing either in full.

Durations are given as numbers of seconds (`lease.ageSeconds`) as well as timestamps, so a policy does not
depend on timestamp arithmetic behaving the same in every CEL implementation.

#### 5.5.3 Where the policy lives in the crawl stage

- The policy travels **inside the signed token** the caller presents: a compact JWS whose payload carries the
  expression as text beside the token's other terms. The signature covers the policy, so the holder cannot
  change it.
- There is **no policy database and no lookup**. Everything needed to evaluate the policy is in the token and
  the attempt context.
- **Size limit: 4,096 bytes** of UTF-8 expression text. The limit is enforced at configuration time, which
  means every place a policy is written down or bound: loading a profile, `profile lint`, and issuing. Over
  the limit is a hard error that names the size and the limit. An oversized policy is not truncated, not
  compressed to fit, and not replaced by a reference. It is not accepted.
- The verifying side enforces the same limit. A token whose policy is over the limit is refused with
  `policy-error`, so a fault in an issuer cannot widen what a verifier accepts.
- A JWS is signed and not encrypted, so **the holder can read the policy**. A policy must not contain a
  secret, and a rule should not rely on the caller being unable to see it.
- With an ML-DSA-87 signature (4,627 bytes) a token that carries a full-size policy is about 12 KB as text. It
  is carried in an environment variable, a file descriptor or a request body. It does not fit in an HTTP
  header on common servers and is not sent in one.

#### 5.5.4 Later stages

Naming a policy by reference and looking it up, which allows policies larger than the limit and allows a
policy to be changed without re-issuing tokens, is revisited for the stages after crawl. It is not specified
here, and nothing in the crawl stage may assume it.

#### 5.5.5 OPEN: how the policy-carrying token sits with §6

Two owner decisions meet here and do not fully agree. This spec states the disagreement and does not settle
it.

| | §6, decided 2026-12-14 | §5.5.3, directed 2026-12-16 |
|---|---|---|
| What the token is | A random reference with nothing inside it. | A signed document that carries the policy. |
| What a redeem needs | The record in the ledger of the keeper that issued it. | The token and a key to verify it. No stored state. |
| What a restart does | Drops every lease. | Nothing, if the verifying key outlives the keeper. |
| A limit on uses, and revoking one lease | A field and a state change on the record. | Not expressible in a signature. They need state somewhere. |

What the two share is the reason §6 was decided: **no secret travels in a token**, there is no vault key that
opens tokens, and material is fetched from the backend only after a decision. A signed token that carries a
policy keeps all of that. The disagreement is only about where a lease's terms live and what survives a
restart.

Three ways to reconcile them:

- **A. The signed token is the lease, and its key is a signing key in custody.** Any keeper that can see the
  public key can redeem it, so a lease works across separate commands and survives a restart. §6.1 and §6.2
  change: the token is no longer opaque, and a restart no longer drops leases. A limit on uses and the
  revocation of a single lease are honoured only by a keeper that holds a ledger while it runs, and a lease
  that asks for either is refused by a keeper that does not. Revoking the signing key ends every lease under
  it.
- **B. The signed token is the lease, and its key is made by the keeper at start and held in memory.** The
  token carries the policy, and §6.2 holds exactly as decided: a restart drops every lease. A lease does not
  work across separate commands. The ledger shrinks to use counts and revoked ids.
- **C. The JWS is a signed policy document and not the lease.** The keeper loads it, and leases stay opaque
  references to records, exactly as §6 says. Nothing in §6 changes. The policy is then stateless and the
  lease is not.

Until the owner chooses, §6 stands as written, §5.5.1 and §5.5.2 hold under any of the three, and §5.5.3 is
read as far as all three agree: the policy is signed, embedded, limited to 4,096 bytes and never looked up.

## §6 Leases (DECIDED 2026-12-14)

> An owner direction of 2026-12-16 on where a policy is carried touches §6.1 and §6.2. The conflict is stated in
> §5.5.5 and is open. This section is unchanged and stands until it is resolved.

### 6.1 What a lease is

A lease is a record in the ledger of the running keeper. The token a holder carries is a random reference to
that record. It contains no secret and nothing to decrypt.

| Field | Meaning |
|---|---|
| Subject | The caller identity the lease was issued to. |
| Asset and operation | One secret to reveal, or one signing key to sign with. |
| Limits | Expiry and number of uses. |
| Issued under | The evidence at issue time, for example presence at a stated time from a named backend. |
| State | Live, ended (revoked or expired) or exhausted. |

Redeeming a lease is an ordinary use (§5). The lease is one piece of evidence at step 2. It is not a bypass
around the decision.

### 6.2 Where a lease lives and what a restart does

A lease lives in the memory of the keeper that issued it. It is not written to a backend and it is not
persisted.

- A keeper that restarts comes back with an empty ledger. Every lease it issued is gone, and so are recent
  presence and any approval that was still pending.
- A caller that presents an old token is refused with `lease-ended` and asks for a new lease, which is a new
  decision. If policy needed presence to issue the first one, it needs presence again.
- There is no refresh token. Standing permission lives in policy and in the pinned identity of the caller,
  not in a credential the caller holds.

A restart can therefore remove authority and can never grant it. A keeper that stops in the middle of a use
does not return the reservation, so a crash can cost budget and cannot create it.

### 6.3 One owner per ledger

Each mutable ledger (leases, use counts, recent presence, pending approvals) has exactly one process that
writes it. Every other process asks that owner. Correctness does not depend on file locks held across
processes.

How far a lease reaches is decided by where its keeper runs:

| Shape | Who owns the ledger | How far a lease reaches |
|---|---|---|
| Embedded | The process that links the library. | That process only. |
| Supervisor | `vaultkeeper run`, for as long as its child lives. | The child's process tree, over a channel the child inherits. |
| User keeper | A per-user background process. | Any process of that user. |
| Sidecar | A keeper under a different user or in a different container. | A sandbox that cannot read the backend at all. |

Embedded and supervisor need no background process and no install step. The order of the other two is open
(§10).

### 6.4 Invariants

- **K1. Budget safety.** A lease never releases more uses than its limit.
- **K2. No release after end.** Nothing is released after a lease is revoked or has expired.
- **K3. No use without a lease.** A redeem needs a live record.
- **K4. No replay.** One reservation releases at most once.

### 6.5 What this retires

When the work in §8.2 step 3 lands, these go, in both runtimes:

- The vault key, `keys.enc`, rotation of the vault key, grace periods and the revocation generation counter.
- JWE tokens and the `jose` dependency, with the wire-compatibility tests between the two implementations.
- The blocklist. Revocation is a state change on the record and takes effect at the next recheck.
- The parts of spec 001 L8 and L9 that exist to let several processes rewrite token state.
- The two wire forms of the trust tier in the `tid` claim.

A secret rotation needs no special handling for outstanding leases. A lease points at an asset, so the next
redeem reads the current version.

The one thing a sealed token could do that a record cannot is be redeemed where no keeper is running. Whether
any caller needs that is open (§10). If one does, the answer is an encrypted export in custody under its own
name, and it is not called a lease.

## §7 Signing suites (DECIDED 2026-12-14)

- A signing key declares one **signing suite**: the algorithm and the signature format it uses. The suite is
  fixed when the key is created.
- A backend advertises the suites it can create and use as a capability (CU2). Asking for a suite it does not
  advertise is refused before any key is created.
- The default is post-quantum. The starter policy allows only ML-DSA suites. A key may be created with Ed25519
  or P-256 only when policy opts that key in by name.
- A verifier pins the public key and its suite together. A signature that verifies under a different suite
  than the pinned one is rejected.
- The signature format stays the detached compact JWS already in use, which names its algorithm in the
  protected header.

Which suites each backend can honestly offer is a property of that backend and its hardware, and is stated
in the backend's capability descriptor, not in this spec.

## §8 Target layout and order of work

### 8.1 Layout

| Crate or package | Layer | Holds | May depend on |
|---|---|---|---|
| `vaultkeeper-custody` | Custody | Backend traits, capability descriptors, all backends, the host ports for files and helper tools. | Nothing in the workspace. |
| `vaultkeeper-keeper` | Keeper | The pure policy module, the ledger, approvals, the audit log, the pin set. | Custody. |
| `vaultkeeper-delivery` | Delivery | Profiles, resolution, sinks, `run` as supervisor, delegated fetch and exec, both ends of the keeper channel. | Keeper. |
| `vaultkeeper-cli` | All | One command tree over the three. | Delivery. |
| `vaultkeeper-wasm` | All | One engine for Node. | Delivery. |
| `@vaultkeeper/custody` (npm) | Custody | A thin typed wrapper over the engine, for consumers that need custody alone. | The engine. |
| `vaultkeeper` (npm) | Keeper and delivery | A thin typed wrapper over the engine. | The engine. |

`vaultkeeper-core` is dissolved into the first three crates. Nothing named `VaultKeeper` remains as an
orchestrator. The host platform trait is split by layer, so each layer's test double implements only the
ports that layer uses.

### 8.2 Order that keeps main releasable

1. Carve custody out with no behaviour change. Then add suites (§7), byte values and evidence.
2. Introduce the keeper and route every existing path through the use flow (§5). Add audit records,
   obligations, and the policy tier with its attempt context (§5.5.1, §5.5.2). Sealed leases still exist at
   this point.
3. Give `run` a supervisor channel and issue leases through it (§6), in the form that open decision 4
   settles (§5.5.5). Then delete the JWE and vault-key code (§6.5), which goes under every option.
4. Replace the TypeScript library's internals with the engine. This is issue #247, without that issue's
   requirement to keep the public API unchanged, because §6 and §7 change it.
5. Move profiles and sinks into delivery.

Retiring the TypeScript CLI in favour of the native one is already planned (#248, #249) and is independent of
this order.

### 8.3 What this supersedes in spec 001

Nothing is superseded by merging this spec. Each row takes effect in the PR that lands the named step, which
updates spec 001 in the same change.

| Spec 001 text | Superseded by | When |
|---|---|---|
| §3.3 **vault key** and §3.3.1 r.4 | §6.5 | Step 3 |
| §3.3 **token** as "compact JWE", and "encrypted" in §3.3.1 r.1 | §6.1: the token is an opaque reference | Step 3 |
| The token-state parts of L8 and L9 | §6.3 | Step 3 |
| §3.3 **signing key** as "the ML-DSA-87 key" | §7 | Step 1 |
| The registry of allowed differences between the two CLIs | #248, #249 | When the TypeScript CLI is retired |

## §9 Vocabulary

Ratified terms are in spec 001 §3.3. This spec uses these additional terms.

| Term | Meaning | Status |
|---|---|---|
| **custody** | The layer that holds material in a backend and operates on it. | Ratified, spec 001 §3.3.3 r.1 |
| **keeper** | The layer, and the single point, that decides, remembers and records every use. | Ratified, spec 001 §3.3.3 r.1 |
| **delivery** | The layer that puts material into a sink for a caller that never receives it. | Ratified, spec 001 §3.3.3 r.1 |
| **signing suite** | The algorithm and signature format a signing key uses. | Decided as a concept (§7). Glossary row proposed. |
| **decision** | Allow, deny or step-up, with a reason code. | Proposed |
| **obligation** | A condition on an allow that must hold before release. | Proposed |
| **evidence** | A fact offered to a decision, with the party that vouches for it. | Proposed |
| **sink** | Where delivered material goes. | Proposed |
| **use** | One release of secret material or one signature. | Proposed |
| **attempt** | One request for a use, whether or not it is allowed. | Proposed |
| **attempt context** | What the keeper knows about an attempt, as the fields a policy can read. Never material. | Proposed |

**Backend** keeps its ratified meaning and is the only noun for a storage adapter. This spec does not use
"store" as a noun or "gate" for the decision point; the second would collide with the term of the same name in
the sibling project attest-it.

Two ratified words shift when §6 lands. **Redeem** then names every use that presents a lease, so there is no
separate step that turns a token into a handle. **Token** still means the wire form, which becomes an opaque
reference.

## §10 Open decisions (owner)

| # | Question | Recommendation | What waits on it |
|---|---|---|---|
| 1 | Which keeper shape comes first after embedded: `run` as supervisor, or a per-user background process? | Supervisor. It needs no install step. | §8.2 step 3 |
| 2 | Is there a caller that needs a lease redeemed where no keeper is running? | None was found. If one exists, add an encrypted export to custody and do not call it a lease. | §6.5 |
| 3 | Are sets of environment variables modelled as profiles of bindings, with backend-side collections as an optional capability? | Yes. | §8.2 step 5. Not specified here. |
| 4 | How does the policy-carrying token of §5.5.3 sit with the lease of §6? Options A, B and C in §5.5.5. | A, if a lease must work across separate commands with no running keeper. Otherwise B. | §6.1, §6.2, §8.2 step 3 |

Not covered by this spec, and left to their own: approval of a change set with one signature, policy named
by reference and looked up (§5.5.4), and remote approval.

## §11 Verification

The invariants K1 to K4 and A1 to A2 are stated as TLA+ models in `docs/specs/003-formal/`, with a README
that gives the command to check them. Each model has one configuration that passes and others that break a
single rule on purpose. A failing configuration is the evidence that the rule matters, and each one is a rule
in §5.2 or §5.4.

The models check the design and not the code. The implementation is held to them in two ways when the keeper
lands:

- The audit record types in §3.1 are the model's events, so a recorded run can be checked as a trace of the
  model.
- Each counterexample becomes a conformance case: two concurrent redeems against a budget of one, a revoke
  during a slow backend call, a delivery that fails after the backend yielded, an approval presented twice,
  and an approval presented for a different request.

The models do not cover cryptography, backend behaviour, side channels or liveness. They assume that
signatures cannot be forged and that a backend reports presence truthfully (CU4).
