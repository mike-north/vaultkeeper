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

| Decision                                                                                                                                                                                                                                               | Date       | Where                   |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------- | ----------------------- |
| The layers are named custody, keeper and delivery.                                                                                                                                                                                                     | 2026-12-15 | §1, spec 001 §3.3.3 r.1 |
| There is one kind of lease: a record held by the running keeper. Sealed JWE leases and the vault key are retired.                                                                                                                                      | 2026-12-14 | §6                      |
| A signing key declares its signing suite. The default is post-quantum, and a verifier pins the key and its suite.                                                                                                                                      | 2026-12-14 | §7                      |
| Policy is a CEL expression that sees whatever is known about an attempt and answers allow or deny.                                                                                                                                                     | 2026-12-16 | §5.5.1, §5.5.2          |
| For the crawl stage the policy is embedded in a signed policy document (a JWS). There is no policy database and no lookup by reference; those are revisited for later stages. Where the keeper gets the document is superseded on 2026-12-17 (§5.5.6). | 2026-12-16 | §5.5.3, §5.5.4          |
| An embedded policy is at most 4 KB. A larger one is a hard error at configuration time and is not accepted.                                                                                                                                            | 2026-12-16 | §5.5.3                  |
| The lease decision of 2026-12-14 holds. The JWS is the policy document and not the lease.                                                                                                                                                              | 2026-12-16 | §5.5.5                  |
| The default needs no ceremony. Stronger protection is opt-in, is never required and does not change how a library builds on vaultkeeper.                                                                                                               | 2026-12-16 | §1.1                    |
| Human presence is supported and never required.                                                                                                                                                                                                        | 2026-12-16 | §1.1                    |
| The trust anchor is a custody capability: sign and verify, with an identity that an agent cannot silently replace.                                                                                                                                     | 2026-12-16 | §2.4                    |
| The keeper is a long-running background daemon, started once with the owner key.                                                                                                                                                                       | 2026-12-17 | §6.3                    |
| A set of environment variables is only a grouping. Each variable has a readable name, an opaque placeholder and its own policy. There is no set-wide policy.                                                                                           | 2026-12-17 | §4.1                    |
| Counted limits (uses and token budgets) live only in the keeper's memory, and no usage count is persisted. A restart ends them and fails closed.                                                                                                       | 2026-12-17 | §6.2                    |
| Policy is stored encrypted in the vault. The keeper loads and evaluates it in memory, and there is no policy file.                                                                                                                                     | 2026-12-17 | §5.5.6                  |
| Policy is written through a short-lived named-pipe edit window, the model of the 1Password Environments `.env` pipe. The owner controls the window.                                                                                                    | 2026-12-17 | §5.5.6                  |
| An environment is delivered as a `.env` file on a named pipe. The keeper serves each read, and nothing is written to disk.                                                                                                                             | 2026-12-17 | §4.4                    |
| The build order is the TypeScript cutover, signing, the keeper daemon with its token API, the proxies of spec 005, then pod vaults.                                                                                                                    | 2026-12-17 | §8.2                    |

**Proposed by this spec.** The building blocks and invariants (§2 to §4), the use flow and obligations (§5), the
reason codes (§5.3), the field names of the attempt context (§5.5.2), which key signs a policy document
(§5.5.3), what is sealed and how a seal fails (§2.4), the anchor tiers and their order (§2.5), the target
layout and order of work (§8),
and every term in §9 that is marked proposed.
Merging this spec accepts them as the design to build against. It does not ratify the proposed terms as
glossary entries; that stays an owner edit of spec 001 §3.3.

**Open.** Listed in §10. Nothing in §1 to §8 depends on how they are answered, except where a section says so.

## §1 The three layers (NORMATIVE)

The layers differ in one thing a caller can test: who receives the material, and what has to be true first.

| Layer        | Promise                                                        | Returns material to                  | Only after                                                           |
| ------------ | -------------------------------------------------------------- | ------------------------------------ | -------------------------------------------------------------------- |
| **Custody**  | Holds material in a backend and operates on it.                | Whoever calls it.                    | Nothing. Custody is a mechanism and makes no decision.               |
| **Keeper**   | Decides, remembers and records every use.                      | Trusted code that embeds the keeper. | A recorded decision whose obligations held.                          |
| **Delivery** | Puts material into a sink for a caller that never receives it. | Nobody. Material goes to a sink.     | A recorded decision, made on behalf of a caller that is not trusted. |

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

### 1.1 Design principle: adoption before strength (NORMATIVE)

The purpose of vaultkeeper is to be used. It is meant to be far better than what people do today, which is an
unlocked password manager that any process can query, or keys in plaintext on disk. It is not meant to be
unbreakable.

The property sought is this: **a person goes from nothing to a governed use with one command and the backend
they already have.** The rules that follow from it:

- **AD1. No ceremony by default.** `npx` and an existing backend, such as 1Password or the operating system's
  keychain, are enough. The default asks for no enrollment, no hardware, no background process to install and
  no policy to write. Whatever the keeper needs for itself it creates on first use.
- **AD2. Stronger is opt-in.** No stronger tier is ever required to use vaultkeeper.
- **AD3. One way to build on it.** Choosing a stronger tier adds protection and changes nothing in the code of
  a library or tool that builds on vaultkeeper. A library author never has to ask their users to set something
  up first.
- **AD4. Presence is supported and never required.** Vaultkeeper can demand that a person approve a use, and
  reports honestly when one did (CU4). No default and no tier makes a person's presence a condition of using
  the product. A policy or a key that a user has set to require presence does.

Adoption inside an organisation usually starts with a few people and reaches security review later. A step
that has to be completed before the first use stops that before it starts.

**What this is worth against an agent.** An agent that runs as the user can ask the backend directly and go
around the keeper. Vaultkeeper adds protection when the agent is blocked from doing that, for example by
tool-use permissions that forbid the `op` command. That block is a **soft wall**: it stops an agent that
follows its permissions and does not stop one that finds another way to the same backend. Documentation says
so wherever it recommends the block. A keeper that runs where the sandbox cannot reach the backend (§6.3,
sidecar) is a harder boundary.

## §2 Custody

### 2.1 Building blocks

| Building block  | Kind   | Holds                                                                                                                                              |
| --------------- | ------ | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Backend         | Entity | One configured instance: its descriptor, and capabilities probed on each call.                                                                     |
| Asset reference | Value  | Backend, kind (secret or signing key), name, and an optional native reference such as `op://Infra/github/token`.                                   |
| Secret value    | Value  | Zeroizing bytes. Never a string.                                                                                                                   |
| Signing key     | Entity | Name, signing suite (§7), public key, and custody facts: when the device demands presence, and its attestation chain when it has one (spec 002).   |
| Outcome         | Value  | Revealed, signed or written, with a version where the backend has one, and with evidence.                                                          |
| Evidence        | Value  | Method, time, the party that vouches (spec 002 `vouchedBy`), and whether the action was forced for this call alone (spec 002 `perApprovalAction`). |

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

### 2.4 The trust anchor

The keeper reads files that decide what it allows: its configuration, including the keys it pins, and the pin
set. Its policy is in the vault and not in a file (§5.5.6). An agent running as the same user, unsandboxed, can write any of them. A file that
is checked against a key kept in another writable file proves nothing, because both can be replaced together.

The **trust anchor** is the signing key that the check starts from. It is a custody capability: a key that
signs and verifies (CU3 applies), with an identity, its public key, that an agent cannot silently replace:
replacing it changes the fingerprint the keeper shows (TA3). This is a narrower sense than spec 002 §0, which
calls vaultkeeper as a whole the product's trust anchor.

- **TA1. Sealed or detected.** Each file above is sealed by the anchor, meaning it carries or is covered by a
  signature that verifies against the anchor. The keeper checks the seal before it acts on the contents.
- **TA2. A broken seal is a refusal.** A missing or unverifiable seal found while loading is a configuration
  error and the keeper does not start (as in §5.5.3). One found while deciding a use is a deny with reason
  `policy-error` (KP3). The keeper never reseals a file that failed its check.
- **TA3. The fingerprint is shown at every start.** The keeper also says when it has just created an anchor.
  A person who compares the fingerprint with one they recorded can tell that the anchor changed.

What seals do not do:

- **They do not stop resealing where signing needs no person.** In the Default tier, and in the Dedicated
  keychain tier while the keychain is unlocked, a process running as the user that can reach the keeper or
  the backend can obtain a valid seal for contents it chose. There, seals detect edits made without the
  keeper and nothing more. Forbidding `op` does not forbid running vaultkeeper. A copied Default-tier anchor
  (§2.5) keeps that ability until the anchor is rotated, which is not settled here.
- **They do not survive deletion.** Deleting the anchor and every sealed file returns the keeper to first use
  (AD1). Only the new fingerprint shows it, and only where a person, not the agent, reads the output.
- **They do not show that a file is the newest one.** An older file with a valid seal still verifies.
- **They do not protect a keeper whose own executable the agent can replace.**

The pinned policy key of §5.5.3 is held in the keeper's configuration, so by TA1 the configuration is sealed.

Not settled here:

- How the pin set, which the keeper itself writes on a first use (§3.1), is sealed. The answer must not make
  an ordinary use wait for a person (AD4) and must not hand an agent a way to seal its own entries.
- Whether the policy signing key may be the anchor itself, and how an anchor is rotated or revoked.
- How an existing, unsealed configuration is adopted. A keeper that seals whatever it finds would seal an
  agent's edits too.

### 2.5 Anchor tiers (PROPOSED, including the order)

Where the anchor key is held decides what it takes to replace it. All tiers give the same sign and verify
capability (AD3).

| Tier                           | Where the anchor lives                                                        | What an agent running as the user can still do                                                                                                                                                                                                                                                     | What the user does                              |
| ------------------------------ | ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| **Default**                    | The backend the user already has.                                             | Sign with the anchor, or replace it, if it can reach that backend, for instance through an unlocked password manager. Where the backend can return the private half, as a password manager item or the file backend can, it can also copy the key and keep signing with it after that access ends. | Nothing.                                        |
| **Dedicated keychain** (macOS) | A keychain of its own, unlocked once when the keeper starts and locked again. | Delete or substitute the keychain. It cannot read the key from the locked keychain without its password.                                                                                                                                                                                           | Enters a password at start.                     |
| **Touch ID** (macOS)           | A Secure Enclave key, used by a signed native binary.                         | Ask for a signature, which raises a prompt that a person can refuse. It cannot extract the key.                                                                                                                                                                                                    | Installs the signed app and touches the sensor. |
| **YubiKey**                    | A key generated on the device, touch policy always.                           | Ask for a signature, which waits for a touch. It cannot extract the key.                                                                                                                                                                                                                           | Owns and touches the key.                       |

In every tier an agent can point a keeper it controls at an anchor it made. The fingerprint is what
distinguishes that keeper from the user's.

Notes on the tiers:

- **A prompt does not show what is signed.** A Touch ID prompt or a YubiKey touch does not let a person check
  the contents, so an agent's request that arrives beside the user's own can be approved by mistake. A cached
  touch or a reused authentication context does not qualify (CU4).
- **Signed binary.** Direction under consideration: ship the native binary signed, in a minimal app bundle
  with a provisioning profile. Keeping a Secure Enclave key in the keychain needs a restricted entitlement
  (`keychain-access-groups`), which macOS honours only with such a profile. A key kept as a Secure
  Enclave-wrapped blob may need none. A prototype decides which route. Signing needs Apple Developer Program
  membership for whoever builds the release, and none for users. A stable Team ID also lets tools such as
  Santa allow the binary by publisher.
- **Password entry.** How often the Dedicated keychain password is entered depends on the keeper shape
  (§10, question 1). It must be entered where the agent cannot read it.
- **Dedicated keychain interfaces.** macOS has deprecated the programming interfaces for file keychains.
  Confirm that what the tier needs still works before building on it.
- **Signing suite.** The anchor is a signing key and follows §7. The Secure Enclave offers ML-DSA only from
  macOS 26, and a device without it needs the opt-in that §7 requires, or is not offered. That opt-in cannot
  rest on a policy that the same anchor seals. Where it is recorded is specified with the keeper's
  configuration (§8.2 step 2).

## §3 Keeper

### 3.1 Building blocks

| Building block   | Kind      | Holds                                                                                                                                                                               |
| ---------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Request          | Value     | Who asks, which asset and operation, which sink, the evidence offered, and the time.                                                                                                |
| Decision         | Value     | Allow with obligations, deny, or step-up with the evidence it would accept. Always a reason code (§5.3).                                                                            |
| Policy           | Value     | Tiers joined by severity: the native floor, the baseline, and narrowing supplied with the request. A tier other than the floor is a CEL expression over the attempt context (§5.5). |
| Lease            | Aggregate | Scope, holder binding, expiry, budget (limit, reserved, spent), evidence at issue, status (§6).                                                                                     |
| Pin set          | Aggregate | Approved hashes for each executable. A first use is recorded only after the operation succeeds.                                                                                     |
| Approval request | Aggregate | Nonce, request digest, expiry, status.                                                                                                                                              |
| Authorization    | Value     | Proof that a decision allowed one request. It cannot be constructed outside the keeper and is consumed by exactly one custody call.                                                 |
| Audit record     | Event     | Request digest, decision, reason, policy hash, evidence summary, outcome. Never material.                                                                                           |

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

| Building block | Kind      | Holds                                                                                                                   |
| -------------- | --------- | ----------------------------------------------------------------------------------------------------------------------- |
| Profile        | Aggregate | Named entries: variable, source, materialization, requirements. Names and requirements only, never values.              |
| Environment    | Value     | The resolved result of a profile at launch (spec 001 §3.3.1 r.8). Never stored.                                         |
| Sink           | Value     | Where material goes: a child's environment, an outbound request, a signature, or the caller itself when policy permits. |
| Client session | Entity    | One connected caller, identified by what its channel can prove.                                                         |

A profile is **only a grouping** (decided 2026-12-17). Each variable in it has a readable name, which is what
a person reads, an opaque placeholder, which is what stands in for the value, and its own policy (§5.5). No
policy attaches to the profile as a whole. Two variables in one profile can be decided differently, and DL2
then refuses the whole launch if any one of them is denied. The requirements a profile file states for an
entry can only narrow that variable's policy (KP2).

### 4.2 Invariants

- **DL1.** Material goes only to the sink the decision named. Anything returned to the caller is redacted.
- **DL2.** A launch resolves every entry or none.
- **DL3.** Delivery holds material for one delivery and zeroes it afterwards.

### 4.3 Ports

A process spawner, an HTTP client that refuses redirects, and a transport for client sessions.

### 4.4 An environment as a named pipe (DECIDED 2026-12-17)

An environment (spec 001 §3.3.1 r.8) is delivered as a `.env` file that is a named pipe, as 1Password
Environments does it. The keeper daemon writes the content when a reader opens the pipe, each time, so a read
sees the current values and policy. Nothing is written to disk.

**What a read returns (tentative, not confirmed by the owner).** Each variable's placeholder by default. A real
value only where that variable's own policy allows direct delivery to the reading process. Every read that
releases a value is a use (§5).

A named pipe does not tell the keeper who opened it. So under the tentative rule a policy that depends on the
caller cannot be satisfied over a pipe: the caller fields are absent, which is a deny (KP3), and the read
returns the placeholder. A variable delivered as a real value over a pipe is readable by any process of the
same user that can open it. How a reader is identified, if at all, and how a placeholder read this way is later
resolved (spec 005 §4.4) are open (§10).

## §5 The use flow (NORMATIVE)

A **use** is one release of secret material or one signature. Every use, in every deployment shape, goes
through the same nine steps, implemented once in the keeper.

| #   | Step     | Who                             | What happens                                                                                                                                                                                                                                        |
| --- | -------- | ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | Request  | Delivery, or the embedding code | Builds a request: the caller (executable hash, trust tier, user), the operation, the asset, the sink, and for a signature the digest of the payload.                                                                                                |
| 2   | Evidence | Keeper                          | Collects what it already knows: a lease record if a token was presented, recent presence, the pin set entry, the use counts.                                                                                                                        |
| 3   | Decision | Keeper, as a pure function      | Evaluates floor, baseline and narrowing and joins them by severity (KP2). The result is a decision, a reason code and a list of obligations.                                                                                                        |
| 4   | Step-up  | Keeper                          | Only when the decision was step-up. The keeper asks a person, locally or through a remote approver. The approval is bound to the digest of this request and is usable once (§5.4). It becomes evidence and the decision is evaluated one more time. |
| 5   | Reserve  | Keeper                          | Checks the budget and reserves one use in a single atomic step, then writes a `reserved` audit record.                                                                                                                                              |
| 6   | Fetch    | Custody                         | The keeper calls the backend with the obligations attached. The backend returns the material or a signature, with evidence of what it enforced.                                                                                                     |
| 7   | Recheck  | Keeper                          | Confirms the lease was not ended while the backend was working. If it was, the material is zeroed and the use is voided.                                                                                                                            |
| 8   | Release  | Keeper, then delivery           | Hands the material to the sink, or returns it to the embedding code. Writes a `released` audit record that names the secret version.                                                                                                                |
| 9   | Settle   | Keeper                          | If the backend yielded nothing, the reservation is refunded. If the backend yielded and the release then failed, the use stays spent.                                                                                                               |

### 5.1 Obligations

An allow is often "allow, provided that". The proviso is a short, closed list that travels with the decision.

| Obligation | Who must satisfy it | How it is checked                                                                                                                                                                                            |
| ---------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `presence` | The backend         | Before the call, the keeper checks that the backend can force presence (a capability, CU2). After the call, it checks the evidence that the backend did (CU4). A backend that cannot prove it fails the use. |
| `budget`   | The keeper          | Step 5. One use is reserved before the backend is called.                                                                                                                                                    |
| `sink`     | Delivery            | Material may go only to the class of sink the decision named, for example a child's environment and never standard output.                                                                                   |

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

| Field            | Present for                                         | Holds                                                                                          |
| ---------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `contextVersion` | All                                                 | The version of this shape. A policy written for a version the engine does not know is refused. |
| `kind`           | All                                                 | `fetch`, `exec`, `reveal` or `sign`.                                                           |
| `now`            | All                                                 | The keeper's clock at step 3.                                                                  |
| `caller`         | All                                                 | `exeHash`, `exePath`, `trustTier`, `user`. What the keeper established about who is asking.    |
| `asset`          | All                                                 | `backend`, `kind` (secret or signing key), `name`.                                             |
| `sink`           | All                                                 | The class of sink the material is headed for.                                                  |
| `lease`          | When a token was presented                          | `issuedAt`, `expiresAt`, `ageSeconds`, and `uses` where the keeper counts them.                |
| `presence`       | When there is presence evidence                     | `method`, `at`, `vouchedBy`, `perApprovalAction` (spec 002).                                   |
| `fetch`          | A delegated fetch                                   | `method`, `scheme`, `host`, `port`, `path`, and the names of the query parameters and headers. |
| `exec`           | A delegated command, or a command launched by `run` | `program`, `args`, `cwd`.                                                                      |
| `sign`           | A signature                                         | `payloadDigest`, and `payloadFormat` when the keeper recognises the payload.                   |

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

- A policy is carried in a **policy document**: a compact JWS whose payload holds the expression as text and
  the `contextVersion` it was written for. The signature covers both, so the document cannot be altered
  without the signing key.
- The keeper holds **the document itself**, loaded from the vault (§5.5.6). A policy is not named by reference
  from another policy, a lease or a token. Everything needed to evaluate a policy is the document and the
  attempt context.
- The keeper verifies the signature when it loads the document, against a key and suite it pins (§7). A
  document that does not verify, or names a `contextVersion` the engine does not know, is a hard error at
  configuration time. The keeper does not start with a policy it could not verify.
- **Size limit: 4,096 bytes** of UTF-8 expression text. The limit is enforced at configuration time, which
  means every place a policy is written down or bound: signing the document, linting it, and loading it. Over
  the limit is a hard error that names the size and the limit. An oversized policy is not truncated, not
  compressed to fit, and not replaced by a reference. It is not accepted.
- Loading enforces the same limit as signing, so a fault in whatever produced the document cannot widen what a
  keeper accepts.
- A JWS is signed and not encrypted. The vault encrypts it at rest (§5.5.6), but it is in the clear while an
  edit window is open. A policy must not contain a secret, and a rule should not rely on a caller being unable
  to see it.
- With an ML-DSA-87 signature (4,627 bytes) a document that carries a full-size policy is about 12 KB as
  text.

**How it meets a lease.** When the keeper issues a lease, the verified policy that governs it becomes part of
the lease record (§6.1). A redeem evaluates the policy held in the record against the attempt context. The
token the caller holds is unchanged by this: it is still an opaque reference and carries neither the policy
nor anything else. A use with no lease is decided against the policy the keeper loaded.

**What is stateless.** The policy is. A keeper that restarts loads the same documents from the vault, once the
vault is unlocked, and needs nothing else to decide as it did before. The lease is not: §6.2 holds as decided, and a restart
drops every lease.

Which key signs a policy document, and how a keeper comes to pin it, is proposed here as a signing key held in
custody and pinned in the keeper's configuration. It is specified with the keeper's configuration when
§8.2 step 2 lands. Whether a policy written through an edit window is still signed this way is open (§10).

#### 5.5.4 Later stages

Naming a policy by reference and looking it up, which allows policies larger than the limit and allows a
policy to be changed without replacing the document in every configuration that carries it, is revisited for
the stages after crawl. It is not specified here, and nothing in the crawl stage may assume it.

#### 5.5.5 How this sits with §6 (RESOLVED by the owner, 2026-12-16)

A policy carried in a signed document invites making that document the lease itself: a token the caller
holds that needs no stored record. That would have changed §6.1 (the token is opaque) and §6.2 (a restart
drops every lease), and it cannot express a limit on uses or the revocation of one lease without state
somewhere. The owner's ruling is that **the decision of 2026-12-14 holds**. The JWS is the policy document and
nothing more. §6 is unchanged.

Two alternatives were considered and not taken: the signed document as the lease with its key in custody,
which would let a lease work across separate commands and survive a restart, and the signed document as the
lease with a key made by the keeper at start and held in memory.

#### 5.5.6 Storage and authoring (DECIDED 2026-12-17)

**Property.** What the keeper allows changes only through input it accepted while the owner had a window open.
At every other time there is nothing on disk to edit.

- Policy is stored **encrypted in the vault**. The keeper daemon loads it, evaluates it in memory, and reads no
  policy file.
- To write policy, the owner has the keeper open an **edit window**: a short-lived named pipe, as 1Password
  Environments serves a `.env` file. The owner edits through the pipe and the window closes. This supersedes
  handing the keeper a policy document in its configuration (§5.5.3).
- The window is the control. **While it is open, any process of the same user that can open the pipe can read
  and write the policy**, as any process can use the 1Password CLI while its vault is unlocked. The owner
  controls who is running during the window, for example by pausing agents or starting none. vaultkeeper does
  not claim to tell those processes apart.

Rules this spec proposes so that the property holds:

- The keeper opens a window only on a request signed by an owner key (spec 005 §3). Otherwise a process could
  open its own window, and the owner would not control when policy can change.
- A window has a bounded lifetime. Closing it, expiry, or a keeper restart removes the pipe.
- Input is applied as a whole or not at all, after it passes the checks of §5.5.1 and §5.5.3. Anything else
  leaves the previous policy in force (KP3).
- The keeper never reads a regular file found at the pipe's path. It treats that as a failed edit, keeps the
  previous policy, removes the file and says so.

**Open risk: editors that save by renaming.** Many editors save by writing a temporary file and renaming it
over the original. That replaces the pipe with a regular file, so the keeper receives nothing and the policy
text is left on disk until the keeper removes it. Some editors may also be unable to read and write a pipe at
all. This is to be tried with common editors before the pipe is built. A FUSE file system is the fallback,
because it can accept a rename, at the price of an extra install.

## §6 Leases (DECIDED 2026-12-14)

### 6.1 What a lease is

A lease is a record in the ledger of the running keeper. The token a holder carries is a random reference to
that record. It contains no secret and nothing to decrypt.

| Field               | Meaning                                                                                        |
| ------------------- | ---------------------------------------------------------------------------------------------- |
| Subject             | The caller identity the lease was issued to.                                                   |
| Asset and operation | One secret to reveal, or one signing key to sign with.                                         |
| Limits              | Expiry and number of uses.                                                                     |
| Issued under        | The evidence at issue time, for example presence at a stated time from a named backend.        |
| Policy              | The verified policy that governs the lease, copied from its policy document at issue (§5.5.3). |
| State               | Live, ended (revoked or expired) or exhausted.                                                 |

Redeeming a lease is an ordinary use (§5). The lease is one piece of evidence at step 2. It is not a bypass
around the decision.

### 6.2 Where a lease lives and what a restart does

A lease lives in the memory of the keeper that issued it. It is not written to a backend and it is not
persisted.

- A keeper that restarts comes back with an empty ledger. Every lease it issued is gone, and so are recent
  presence and any approval that was still pending.
- A caller that presents an old token is refused with `lease-ended` and asks for a new lease, which is a new
  decision. If policy needed presence to issue the first one, it needs presence again.
- No count of uses or token budget is written anywhere to be read back (decided 2026-12-17). The audit log
  records each use, and a keeper never rebuilds a count from it. A restart ends every counted limit, and what
  was limited is refused until it is issued again.
- There is no refresh token. Standing permission lives in policy and in the pinned identity of the caller,
  not in a credential the caller holds.

A restart can therefore remove authority and can never grant it. A keeper that stops in the middle of a use
does not return the reservation, so a crash can cost budget and cannot create it.

### 6.3 One owner per ledger

Each mutable ledger (leases, use counts, recent presence, pending approvals) has exactly one process that
writes it. Every other process asks that owner. Correctness does not depend on file locks held across
processes.

How far a lease reaches is decided by where its keeper runs:

| Shape       | Who owns the ledger                                          | How far a lease reaches                                      |
| ----------- | ------------------------------------------------------------ | ------------------------------------------------------------ |
| Embedded    | The process that links the library.                          | That process only.                                           |
| Supervisor  | `vaultkeeper run`, for as long as its child lives.           | The child's process tree, over a channel the child inherits. |
| User keeper | A per-user background process.                               | Any process of that user.                                    |
| Sidecar     | A keeper under a different user or in a different container. | A sandbox that cannot read the backend at all.               |

**Decided 2026-12-17:** the keeper is a long-running background daemon, started once with the owner key. The
owner private key does not enter it: it stays in its backend and signs (spec 005 §3.2). Embedded and supervisor
need no background process and no install step. How the daemon sits with the default of §1.1 (AD1), which asks
for no background process, is open (§10).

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

| Crate or package             | Layer               | Holds                                                                                                        | May depend on             |
| ---------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------- |
| `vaultkeeper-custody`        | Custody             | Backend traits, capability descriptors, all backends, the host ports for files and helper tools.             | Nothing in the workspace. |
| `vaultkeeper-keeper`         | Keeper              | The pure policy module, the ledger, approvals, the audit log, the pin set.                                   | Custody.                  |
| `vaultkeeper-delivery`       | Delivery            | Profiles, resolution, sinks, `run` as supervisor, delegated fetch and exec, both ends of the keeper channel. | Keeper.                   |
| `vaultkeeper-cli`            | All                 | One command tree over the three.                                                                             | Delivery.                 |
| `vaultkeeper-wasm`           | All                 | One engine for Node.                                                                                         | Delivery.                 |
| `@vaultkeeper/custody` (npm) | Custody             | A thin typed wrapper over the engine, for consumers that need custody alone.                                 | The engine.               |
| `vaultkeeper` (npm)          | Keeper and delivery | A thin typed wrapper over the engine.                                                                        | The engine.               |

`vaultkeeper-core` is dissolved into the first three crates. Nothing named `VaultKeeper` remains as an
orchestrator. The host platform trait is split by layer, so each layer's test double implements only the
ports that layer uses.

### 8.2 Order that keeps main releasable

1. Carve custody out with no behaviour change. Then add suites (§7), byte values and evidence.
2. Introduce the keeper and route every existing path through the use flow (§5). Add audit records,
   obligations, and the policy tier with its attempt context (§5.5.1, §5.5.2). Sealed leases still exist at
   this point.
3. Run the keeper as a background daemon, give `run` a channel to it and issue record leases through it (§6).
   Then delete the JWE and vault-key code (§6.5).
4. Replace the TypeScript library's internals with the engine. This is issue #247, without that issue's
   requirement to keep the public API unchanged, because §6 and §7 change it.
5. Move profiles and sinks into delivery.

Retiring the TypeScript CLI in favour of the native one is already planned (#248, #249) and is independent of
this order.

**Order from here (agreed with the owner 2026-12-17).** This takes precedence over the numbering above where
the two differ.

1. The TypeScript cutover (step 4 above).
2. Signing.
3. The keeper daemon with its token API (spec 005).
4. The proxies of spec 005.
5. Pod vaults (spec 005 §6).

The pipes of §4.4 and §5.5.6 need the daemon, so they cannot come before item 3. Where they fall after that is
not decided.

### 8.3 What this supersedes in spec 001

Nothing is superseded by merging this spec. Each row takes effect in the PR that lands the named step, which
updates spec 001 in the same change.

| Spec 001 text                                                  | Superseded by                          | When                               |
| -------------------------------------------------------------- | -------------------------------------- | ---------------------------------- |
| §3.3 **vault key** and §3.3.1 r.4                              | §6.5                                   | Step 3                             |
| §3.3 **token** as "compact JWE", and "encrypted" in §3.3.1 r.1 | §6.1: the token is an opaque reference | Step 3                             |
| The token-state parts of L8 and L9                             | §6.3                                   | Step 3                             |
| §3.3 **signing key** as "the ML-DSA-87 key"                    | §7                                     | Step 1                             |
| The registry of allowed differences between the two CLIs       | #248, #249                             | When the TypeScript CLI is retired |

## §9 Vocabulary

Ratified terms are in spec 001 §3.3. This spec uses these additional terms.

| Term                | Meaning                                                                                  | Status                                            |
| ------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------- |
| **custody**         | The layer that holds material in a backend and operates on it.                           | Ratified, spec 001 §3.3.3 r.1                     |
| **keeper**          | The layer, and the single point, that decides, remembers and records every use.          | Ratified, spec 001 §3.3.3 r.1                     |
| **delivery**        | The layer that puts material into a sink for a caller that never receives it.            | Ratified, spec 001 §3.3.3 r.1                     |
| **signing suite**   | The algorithm and signature format a signing key uses.                                   | Decided as a concept (§7). Glossary row proposed. |
| **decision**        | Allow, deny or step-up, with a reason code.                                              | Proposed                                          |
| **obligation**      | A condition on an allow that must hold before release.                                   | Proposed                                          |
| **evidence**        | A fact offered to a decision, with the party that vouches for it.                        | Proposed                                          |
| **sink**            | Where delivered material goes.                                                           | Proposed                                          |
| **use**             | One release of secret material or one signature.                                         | Proposed                                          |
| **attempt**         | One request for a use, whether or not it is allowed.                                     | Proposed                                          |
| **attempt context** | What the keeper knows about an attempt, as the fields a policy can read. Never material. | Proposed                                          |
| **policy document** | A signed JWS that carries one policy as text.                                            | Proposed                                          |
| **trust anchor**    | The signing key that the keeper's seal checks start from (§2.4).                         | Decided as a concept. Glossary row proposed.      |
| **edit window**     | The short time in which the keeper serves policy on a named pipe for writing (§5.5.6).   | Decided as a concept. Glossary row proposed.      |
| **seal**            | A signature over a file the keeper depends on, checked against the trust anchor.         | Proposed                                          |

**Backend** keeps its ratified meaning and is the only noun for a storage adapter. This spec does not use
"store" as a noun or "gate" for the decision point; the second would collide with the term of the same name in
the sibling project attest-it.

Two ratified words shift when §6 lands. **Redeem** then names every use that presents a lease, so there is no
separate step that turns a token into a handle. **Token** still means the wire form, which becomes an opaque
reference.

## §10 Open decisions (owner)

| #   | Question                                                                                                                            | Recommendation                                                                                                                                 | What waits on it                 |
| --- | ----------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- |
| 1   | Decided 2026-12-17: the background daemon (§6.3).                                                                                   | —                                                                                                                                              | —                                |
| 2   | Is there a caller that needs a lease redeemed where no keeper is running?                                                           | None was found. If one exists, add an encrypted export to custody and do not call it a lease.                                                  | §6.5                             |
| 3   | Decided 2026-12-17: a set is a grouping only, with policy per variable (§4.1). Are backend-side collections an optional capability? | Yes.                                                                                                                                           | §8.2 step 5. Not specified here. |
| 4   | Does embedded use, with no daemon and no policy to write, remain the default (AD1)?                                                 | Yes. The daemon is what a user starts to get actors, policy and limits that several processes share.                                           | §1.1, §8.2 step 3                |
| 5   | Is a policy written through an edit window still a signed document, and who signs it?                                               | Yes. When the window closes, the keeper shows the change and the owner signs it, so an edit made by another process during the window is seen. | §5.5.6                           |
| 6   | If the named pipe fails with common editors, is FUSE acceptable despite the install?                                                | Try the pipe first.                                                                                                                            | §5.5.6                           |
| 7   | What may a read of an environment pipe return, given that the reader cannot be identified?                                          | Placeholders, and a real value only for a variable whose policy says any reader may have it.                                                   | §4.4                             |

Not covered by this spec, and left to their own: approval of a change set with one signature (spec 004), policy named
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
