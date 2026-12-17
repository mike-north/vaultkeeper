# Architecture Spec — Change-set signing: one approval, many seals

An approver approves a **change set**: several pending tool versions, reviewed together. One signature covers the
whole set, and where the key is configured for presence, one presence check does. Afterwards each tool in the set
has its own **seal**, and a verifier that never held the key can check any one seal offline. This spec states the
contract between the three parties that make that possible, and the rules vaultkeeper's part of it is held to.

| Party                             | Does                                                                                                                                                                | Never does                             |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| **Caller** (toolfab is the first) | Hashes each tool's content, shows the approver the change set and review findings, asks for the approval, and verifies a seal before it runs a tool.                | Holds or uses the signing key.         |
| **vaultkeeper**                   | Holds the signing key, decides whether this approval may proceed, obtains presence when the key is configured to require it, signs once, records the use.           | Reads tool content, or stores seals.   |
| **attest-it**                     | Owns who may sign and which seals exist: it wraps the signed statement into one seal per tool, stores them, records revocations, and offers a local offline verify. | Hashes tool content, or holds the key. |

It builds on [spec 003](003-layer-split.md) (the use flow, the `sign` use, signing suites, evidence) and
[spec 002](002-verifier-visible-assurance.md) (what a verifier may learn about presence). It changes no
committed surface artifact by itself. Each step in §8 that changes a surface carries its own update to spec 001,
as §3.5 of that spec requires, and §8.1 lists the edits owed to other specs.

## §0 Status of each part

**Decided by the owner.**

| Decision                                                                                                                                                                                                                            | Date       | Where       |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- | ----------- |
| The flow: one approval covers a change set (with one presence check where configured), vaultkeeper signs with a pinned key, attest-it mints one seal per tool, the caller is verify-only.                                           | 2026-12-13 | §1          |
| attest-it is owned by the Vaultkeeper project and keeps its reason for existence: signers, seals, verification.                                                                                                                     | 2026-12-14 | §1          |
| The signing key is pinned outside any repository. The approval policy lives in user configuration beside it, for user-level tools only. Project-level tools come later.                                                             | 2026-12-13 | §1, §6      |
| Nothing depends on attest-it's current seal format or on Ed25519, so no backward compatibility is owed.                                                                                                                             | 2026-12-17 | §7          |
| A signing key declares its suite. The default is post-quantum, and a verifier pins the key and its suite.                                                                                                                           | 2026-12-14 | spec 003 §7 |
| Post-quantum is encouraged, not required. Classical hardware keys (YubiKey, Secure Enclave) are supported for approval keys when the approver names the suite. Revisit only if pre-quantum cryptography is shown to be compromised. | 2026-12-17 | §6.2, §8.1  |
| vaultkeeper never requires human presence. It supports presence and can be configured to require it for a key, but the default is off and automation works without it.                                                              | 2026-12-17 | CS8, §4.2   |
| Revocation is gated by a revoke role or permission, not by presence.                                                                                                                                                                | 2026-12-17 | §5.3        |
| The pure verifier (§5) is its own small crate and package, with no dependency on custody, keeper or delivery.                                                                                                                       | 2026-12-17 | §5.4        |
| One change set holds at most 4,096 subjects, and a larger set is a hard error.                                                                                                                                                      | 2026-12-17 | §3.1        |
| attest-it's seal envelope gets its own short spec in the attest-it repository, citing §3.3 and §5 of this spec.                                                                                                                     | 2026-12-17 | §7          |

**Proposed by this spec.** Everything else: the statement format (§3), the signing use and its rules (§4), the
verification procedure and reason codes (§5), the presence routes (§6) and the order of work (§8). Merging this
spec accepts them as the design to build against. It does not ratify the proposed terms in §9.

**Open.** None at present (§10).

## §1 The flow (NORMATIVE)

1. The caller hashes each tool version in the change set and builds a list of **subjects**: an identifier and a
   SHA-384 digest each. How the digest is computed is the caller's business and is opaque here.
2. The caller asks vaultkeeper to **prepare** a change set over those subjects (§4.1). The keeper builds the
   statement payload (§3) and returns its digest. The caller shows the approver the subjects, its findings and a
   short form of that digest.
3. The caller asks vaultkeeper to **sign** the prepared statement. vaultkeeper runs the ordinary use flow
   (spec 003 §5) once. Where the key is configured to require presence, the approver gives it once, at step 4 of
   that flow or inside the backend at step 6. One signature comes back: the **approval statement** (§3).
4. The caller gives the statement and the subjects to attest-it, which returns one seal per subject (§7).
5. Later, to run a tool, the caller computes its digest again and asks attest-it to verify that tool's seal
   against the signer pin (§5). No keeper, no network and no key are involved.

The unit of approval is the change set and the unit of verification is one tool. A statement covers a whole set
and a seal proves one member of it.

## §2 Invariants

- **CS1. One approval, one signature, one use.** Approving a change set of any size is exactly one use in the
  sense of spec 003 §5: one reservation, one backend signature, one audit record pair. It is never N uses.
  Preparing a statement is not a use and releases nothing.
- **CS2. What the keeper was given is what is signed.** The approval is bound to the digest of the exact statement
  payload that is signed (spec 003 A1). The keeper builds the payload itself from the subjects it was given, and
  nothing the backend returns is added to it. This does not by itself show that the subjects the approver saw are
  the ones the caller supplied (§4.3).
- **CS3. No content.** Custody and the keeper see subject identifiers and digests, never tool content. The audit
  records carry the statement digest, the root, the subject count and the scope, and never a subject's digest list.
- **CS4. The verifier is self-sufficient.** A seal together with the verifier's configuration (§5.1) is enough to
  verify. Verification never calls a keeper, a backend or the network.
- **CS5. The verifier fails closed.** Any malformed, unrecognised or unverifiable input is a refusal with one
  reason code from the closed set in §5.2. An unrecognised code is a refusal too.
- **CS6. Presence is reported only as forced.** The presence a seal reports is the presence spec 003 CU4 allows:
  an action that was forced for this signature. Anything weaker is reported as the weaker thing, or not at all
  (§3.2, §6).
- **CS7. A key signs only the format of its role.** A key is configured in the keeper with one role, `approve` or
  `revoke`. An `approve` key signs `vk.change-set` statements and nothing else. A `revoke` key signs
  `vk.revocation` statements and nothing else. The JWS `typ` differs per format, so a signature made for one
  purpose cannot be presented for another. The keeper enforces this. A key held in a device that signs any hash
  has no such property of its own, so the rule holds only for signatures that pass through the keeper (§4.3).
- **CS8. Presence is never mandatory.** Nothing in this contract requires a human. A key with no presence setting
  signs without one, and automation works on it. Presence is an optional setting of a key (§4.2). A verifier that
  wants it asks for it in its own configuration (§5.1 step 8) and refuses seals that do not show it.

## §3 The approval statement (NORMATIVE, proposed)

### 3.1 Subjects and the tree

A **subject** is `{ id, digest }` and nothing else.

- `id`: a UTF-8 string of 1 to 256 bytes in Unicode normalisation form NFC, with no code point in the Unicode
  categories Cc (control) or Cf (format, which includes the bidirectional controls). The caller chooses it, for
  example a tool name and version. Within one statement, ids are unique as byte strings. The keeper refuses an id
  that breaks these rules, and the verifier refuses a subject whose id does.
- `digest`: the SHA-384 of the tool content as the caller defines it, exactly 48 bytes, written as unpadded
  base64url. It is compared as decoded bytes.

The keeper sorts subjects by `id` in byte order, and that is the committed order. The order the caller displays
is free. The keeper then builds a binary Merkle tree by the algorithm of RFC 9162 §2.1.1, with SHA-384 throughout
and with domain separation: a leaf hash is `SHA-384(0x00 || canonical-subject)` and an inner hash is
`SHA-384(0x01 || left || right)`. The canonical form of a subject is its JSON under RFC 8785.

The limit is 1 to 4,096 subjects per statement, and anything outside it is a hard error. An empty set is refused,
and a larger set is not truncated. The limit exists so that a seal's proof stays small (at most 12 hashes). It
does not make a large set reviewable, and the caller remains responsible for showing it sensibly.

### 3.2 The statement payload

The statement is a JSON object with exactly these members, serialised under RFC 8785. It is the payload of a
detached compact JWS.

| Member      | Holds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `v`         | `1`. A verifier that does not know the version refuses (§5.2).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `typ`       | `vk.change-set`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `setId`     | At least 128 random bits, base64url, chosen by the keeper at prepare.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `scope`     | `user`. The value `project` is reserved. A verifier accepts only the scopes its configuration lists for this key.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `root`      | The tree root, unpadded base64url.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `count`     | The number of subjects, 1 to 4,096.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `issuedAt`  | The keeper's clock at prepare, in whole seconds since the Unix epoch, UTC.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `notAfter`  | Optional. Whole seconds since the epoch. A verifier refuses the statement at or after it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `kid`       | The signing key's identifier, as spec 001 defines it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `caller`    | Optional. The executable hash of the caller as the keeper established it (spec 003 §5.5.2). A verifier may require a value.                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `assurance` | Present on every keeper-signed statement. The assurance object of spec 002 §5 for this signature (`perApprovalAction`, `vouchedBy`, `mechanism`, `enrollmentVerification`, evidence). Its evidence is enrollment evidence only. Evidence specific to one signature, such as the R2 assertion, goes in the seal envelope outside the signed payload, because the assertion is bound to this payload's digest. The keeper computes it at prepare from the key's enrollment facts and the presence setting in force, and refuses to sign if the use then fails to produce the evidence it claims (§4.2). |

The statement does not list the subjects. They are recoverable only by whoever was given them, and each seal
proves only its own.

The JWS protected header carries `alg` (the key's suite, spec 003 §7), `kid` and `typ` set to
`vk.change-set+jws`, with the detached-payload parameters spec 001 already defines for signatures and no other
parameter. Adding `typ` is a change to that format, listed in §8.1.

### 3.3 What a seal must carry

attest-it owns the seal envelope. To be verifiable under §5 it must carry, unaltered: the statement payload bytes,
its detached JWS, the subject `{ id, digest }`, and the inclusion proof (leaf index, tree size and the sibling
hashes). The envelope may add anything else, but a verifier must not need an added member to apply §5.

### 3.4 The revocation statement

A revocation is a second statement type, signed by a `revoke` key. Its payload has exactly these members, under
RFC 8785, with the JWS `typ` `vk.revocation+jws`.

| Member     | Holds                                                                                                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `v`        | `1`.                                                                                                                                           |
| `typ`      | `vk.revocation`.                                                                                                                               |
| `kid`      | The `revoke` key's identifier.                                                                                                                 |
| `target`   | The `kid` of the approval key whose statements this revokes. A revoke key can only revoke what its pin entry names it as authorised to revoke. |
| `seq`      | An integer that increases by one with each revocation statement for this `target`, starting at 1.                                              |
| `issuedAt` | Whole seconds since the epoch.                                                                                                                 |
| `revokes`  | 1 to 1,024 entries, each `{ setId }` (the whole set), `{ setId, id }` (one subject) or `{ digest }` (any seal over that content).              |

## §4 The signing use

### 4.1 Prepare and sign

Signing a change set is a `sign` use (spec 003 §5) in two calls. **Prepare** takes the subjects, the scope and an
optional `notAfter`, checks §3.1, and returns the statement payload, its digest and a prepare handle. It records nothing a verifier can
rely on, and the handle expires after ten minutes or on first use. **Sign** takes the handle and runs the use
flow, which establishes the caller again and refuses with `caller-changed` if it differs from the one recorded at
prepare. The approval at step 4 is bound to the digest of the prepared payload (spec 003 A1), and the keeper signs
those bytes and no others.

The attempt context gets one additive field, `sign.changeSet`, which per spec 003 §5.5.2 needs no new
`contextVersion`. The existing `sign.payloadFormat` takes the value `vk.change-set.v1`.

| Field            | Holds                                                                |
| ---------------- | -------------------------------------------------------------------- |
| `sign.changeSet` | `scope`, `count`, `setId`, `notAfter`. Never subject ids or digests. |

`sign.payloadDigest` is the SHA-384 of the canonical statement payload. A policy can say things such as: the format
is a change set, the scope is `user`, the count is at most 200, `caller.exeHash` is a known value. A policy answers
allow or deny only (spec 003 §5.5.1).

### 4.2 Presence

Presence is optional. An approval key has a setting, "presence on every use", that is **off by default**. When it
is off the keeper signs without asking anyone, so a pipeline or an agent can approve with the key it was given.

When it is on, the floor reads the setting and enforces it. For a key whose device forces the touch (route R1,
§6.2) it is a `presence` obligation (spec 003 §5.1), and a use whose backend cannot prove it is refused with
`presence-unavailable` or `presence-not-proven`. For a key held in custody (route R2) it is a step-up at step 4 of
the use flow, and a failure is `approval-unavailable`, `approval-refused` or `approval-expired` (spec 003 §5.3).
The setting is not part of a policy expression, because spec 003 §5.5.1 keeps step-up out of the expression.

The `assurance` member (§3.2) is computed from the enrollment facts of the key and the setting in force when the
statement is prepared. It is never copied from a stale record. When presence is off it says so, with `perApprovalAction: false` as spec 002 §1 defines for an automation signer, and it is not omitted. If the
evidence its `assurance` claims is not produced (it arrives at step 4 for R2 and at step 6 for R1), the signature is
withheld and zeroed and never released at step 8. The use stays spent (spec 003 §5.2 rule 3) and fails with
`presence-not-proven` for R1 or the `approval-*` code for R2.

A change set is signed with no lease. A lease would let a second approval ride on the first one's presence, and
the point of this flow is that each approval is its own act. Operation-bound leases for signing (#349) are not
needed: the digest binding in CS2 does what they were meant to do.

### 4.3 What the approver is shown, and what that proves

The approval is shown by the caller, which has the findings. The keeper's own prompt, where it shows one, names
the scope, the count and a short form of the payload digest, and lists the subjects when there are ten or fewer.
The caller shows the same short form. Three limits are part of the contract:

- The keeper signs the subjects it was handed. If the caller is compromised it can display one set and submit
  another. The short digest does not prevent that, because the caller can compute it for whatever it submits. A
  display the caller cannot influence needs a keeper outside the caller's process, and in the embedded shape the
  keeper prompt runs inside the caller. Binding the caller's identity (`caller`, §3.2) lets policy and verifier
  insist on a known caller, and no more than that.
- Where a touch is required, a touch on a device that cannot display anything (a YubiKey) proves that someone
  touched it during a signature. It does not prove they read a screen, and it does not prove the touch was for
  this statement: malware with the same user's access can queue its own signing request so that the approver's
  touch for a legitimate request signs it instead, or can call a PIV or Secure Enclave key directly and skip the
  keeper's rules. The keeper verifies the signature a backend returns over its own payload before releasing it,
  which stops a wrong or forged result and does not stop either attack.
- In the embedded shape a compromised caller can also sign through custody directly, with any `caller` value and
  any `vouchedBy: vaultkeeper` claim, so those two are only claims there. The toolfab integration needs a keeper
  outside the caller's process for them to carry weight. An R1 claim is unaffected, because step 8 checks it
  against the pinned key.
- **The caller's display is therefore a trusted component of the approval,** and so is the account the keeper and
  the pin live in. This spec does not remove those assumptions.

### 4.4 Audit

The keeper writes the two records of spec 003 §5 steps 5 and 8. They hold the statement digest, the root, scope,
count, `setId`, the decision and reason, the policy digest and the presence evidence summary. They hold no
subject. The record of what was approved is the subject list, which attest-it retains with the seals.

## §5 Verification (NORMATIVE, proposed)

### 5.1 Procedure

A verifier is given a seal, the subject `id` and the digest it computed for the tool, and its configuration: the
pinned keys (each with its `kid`, public key, suite, role, the scopes it accepts and, for a `revoke` key, the
`approve` keys it may revoke), a revocation set, the time, and optionally a maximum age and a required `caller`
and assurance. It does these in order and stops at the first refusal. The reason code for each step is in §5.2.

1. Parse strictly. The seal has every member §3.3 requires. The statement bytes parse as JSON with no duplicate
   member and no member outside §3.2, they equal their own RFC 8785 form, `v` is known, and `typ` is exactly `vk.change-set`. The JWS
   header has no parameter outside §3.2.
2. Select the pinned key whose `kid` equals the header `kid`. It must hold the `approve` role. The header `alg`
   must equal its pinned suite, the header `typ` must be `vk.change-set+jws`, and the payload `kid` must equal the
   header `kid`.
3. The JWS verifies over the statement bytes under that key's public key.
4. `scope` is one the pin accepts. `issuedAt` is not later than the verifier's clock plus 300 seconds. `notAfter`,
   if present, is later than the clock, and if a maximum age is set the clock minus `issuedAt` is within it.
5. The subject `id` matches the rules of §3.1 and equals the expected `id`. `count` is 1 to 4,096, the tree size in the
   proof equals `count`, the leaf index is below `count`, and the proof has exactly the length the pair (index, `count`) dictates. The proof, checked by
   the algorithm of RFC 9162 §2.1.3.2 from the leaf hash of the canonical subject, leads to `root`.
6. The subject digest, as decoded bytes, equals the digest the verifier computed for the tool now.
7. Nothing in the revocation set names this seal. Only revocations whose `target` equals the seal's `kid` count,
   and they name it by `setId`, by (`setId`, `id`) or by digest (§5.3).
8. If the verifier requires a `caller`, the statement's `caller` equals it. If it requires an assurance, the
   statement carries one that meets it under spec 002: an absent or unknown `assurance`, or a `vouchedBy` the
   verifier does not recognise, is refused. An assurance marked as a test artifact is refused whether or not one is required (spec 002). Where the
   evidence names a party the verifier can check without vaultkeeper, such as a device attestation chain to a
   pinned root, it checks that the attested key is the pinned key.

A seal whose signature verifies under a suite other than the pinned one is refused at step 2. It is never
re-tried under another suite.

### 5.2 Reason codes

The closed set, each with the step that yields it:

| Code                     | Step | Meaning                                                                          |
| ------------------------ | ---- | -------------------------------------------------------------------------------- |
| `seal-malformed`         | 1    | Missing, duplicate or unknown member, non-canonical bytes, bad header.           |
| `unsupported-version`    | 1    | `v` or `typ` not known.                                                          |
| `signer-unknown`         | 2    | No pinned key for the `kid`, or it lacks the `approve` role, or the kids differ. |
| `suite-mismatch`         | 2    | `alg` differs from the pin, or the header `typ` is wrong.                        |
| `signature-invalid`      | 3    | The JWS does not verify.                                                         |
| `scope-not-accepted`     | 4    | The pin does not accept this scope.                                              |
| `expired`                | 4    | `notAfter` passed, older than the maximum age, or `issuedAt` in the future.      |
| `subject-mismatch`       | 5    | The subject `id` differs from the expected one or breaks §3.1.                   |
| `proof-invalid`          | 5    | Index, size, proof length or hashes are wrong.                                   |
| `digest-mismatch`        | 6    | The content digest differs.                                                      |
| `revoked`                | 7    | An accepted revocation names this seal.                                          |
| `caller-mismatch`        | 8    | The required `caller` differs or is absent.                                      |
| `assurance-insufficient` | 8    | The assurance is absent, unknown, a test artifact, or below the requirement.     |

A refusal carries exactly one. attest-it maps them onto its own failure classes and its schema version moves
with the mapping.

### 5.3 Revocation

A revocation is the statement of §3.4. A verifier holds a **revocation set** in its configuration and accepts a
revocation only if it verifies under a pinned key holding the `revoke` role that is authorised for the `target`,
with the header `typ` `vk.revocation+jws`, the same strict parsing as step 1, a payload `kid` equal to the header
`kid`, and an `alg` equal to the pinned suite. Two revocations with the same `target` and `seq` and different bytes are
a load error. The `revoke` key may be different
from the approval key, so a revoke key can live in an automated setting that no one approves from, and because it
has the `revoke` role and not `approve`, stealing it cannot mint seals.

- **Revocation is gated by a role, not by presence.** Whether a `revoke` key also requires presence is that key's
  own setting (§4.2).
- **A revocation that does not verify is a load error,** not something to skip. A verifier does not start with a
  revocation set it could not verify, as spec 003 §5.5.3 requires of a policy document.
- **Sequence.** For each `target` a verifier accepts revocations in `seq` order with no gap, and may hold a
  minimum `seq` so that deleting recent entries is noticed. A missing or truncated set cannot be detected without
  that minimum, and offline revocation is only as fresh as the set the verifier holds.
- **Rollback is not a revocation.** An older approved version stays valid until something names it. A caller that
  wants a newer version to replace an older one revokes the older ids.
- **A compromised approval key** is handled by removing its pin, which fails every seal under it at step 2.
  Offline verification cannot tell a seal made before the compromise from one made after it, so removing the pin
  is all-or-nothing, and `notAfter` and a maximum age limit the damage window.
- Anyone who can rewrite the pin and the revocation set, such as malware running as the same user, can change
  what a verifier accepts. The trust anchor is only as strong as the account it lives in.

### 5.4 Where the verifier lives

The procedure in §5.1 is implemented once, as a pure function, in its own crate and npm package. It depends on no
other vaultkeeper crate or package, so a caller that only verifies, such as toolfab or attest-it, needs neither a
keeper nor custody. The Rust and TypeScript implementations share the test vectors that go with the conformance
cases in §11. Step 8 uses the assurance model of spec 002, which ships in this crate when §8 step 4 lands. Until
then the verifier has no step 8 and refuses any seal when a requirement is configured.

## §6 Pinning and presence routes

### 6.1 The pin

`vaultkeeper key create` for an approval key prints a **signer pin**: `kid`, suite, public key and role. The
approver places it in the verifier's user configuration, outside any repository, beside the approval policy, with
the scopes it accepts there. A repository cannot change it, which is the property that the in-repo policy of
attest-it cannot give (§7).

### 6.2 When presence is wanted: two honest routes to "touch once"

This section applies only to a key that is configured to require presence (§4.2). A key that is not simply signs,
and its seal reports `perApprovalAction: false`. A post-quantum signature cannot be forced by a touch in most hardware
today, so this spec names two routes and does not blur them. As of 2026-12-17 Yubico offers ML-DSA for FIDO2 and
PIV only in a beta that its own page says is not for production use, and Apple documents ML-DSA in CryptoKit
without saying whether a Secure Enclave key can hold it. Both facts should be rechecked when the work starts.

| Route                   | Key                                                                                                                                                                                                                                                                  | Presence                                                                                            | A verifier learns                                                                                                                                                                                 |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **R1. Hardware-forced** | A key generated in and bound to a device that demands a touch or biometric for every signature: a YubiKey or a Secure Enclave key. Today that means a classical suite (P-256), which the approver selects by naming the suite when the key is created (spec 003 §7). | Forced by the device for this signature.                                                            | `perApprovalAction: true` and the party that vouches (spec 002), with the enrollment chain, which it can re-check.                                                                                |
| **R2. Keeper-gated**    | A post-quantum key held in custody.                                                                                                                                                                                                                                  | A local authenticator assertion collected at step 4, bound to the request digest (spec 003 A1, A2). | `vouchedBy: vaultkeeper` and that the keeper required an assertion for this signature. The key itself was not locked behind the touch, so malware that can read the backend can sign without one. |

R1 is the stronger claim and uses a classical suite for that key. R2 keeps the post-quantum default and claims
less. The same ruling applies to a `revoke` key.

Post-quantum suites are the default and the recommendation, and nothing here removes a classical suite. The
owner's ruling (2026-12-17) is that the product is not limited to post-quantum until pre-quantum cryptography is
actually shown to be compromised. Hardware that holds a post-quantum key (Yubico's beta, Apple's CryptoKit) moves a
key from R2 to R1 without any change to this contract, because the suite is a property of the key and the pin
(spec 003 §7).

The seal says which route made it, through `assurance`, and the verifier's configuration chooses what it accepts.
For a key that is configured for presence, the recommended route is R1 where a device is enrolled and R2 otherwise.

## §7 What this means for attest-it

Recorded here so that the contract is complete. attest-it's own spec governs how it is done.

- It adopts spec 003 §7: seals are signed under the signer's suite, defaulting to ML-DSA-87, and it stops
  being Ed25519-only. Because nothing uses it yet, the seal format and `API_SCHEMA_VERSION` can change freely.
- Seals are no longer one per gate fingerprint derived from globs. A seal is the per-tool form in §3.3, made from
  a caller-supplied digest. The glob-based fingerprint stays for its existing in-repository use if the owner
  wants it to.
- The signer pin and policy live in a user-level trust anchor outside any repository. Its existing
  `trustedPolicyPath` support is the starting point.
- Its seal envelope gets its own short spec in its repository, which cites §3.3 and §5 here.
- It adds revocation (§3.4, §5.3) and a `verifySeal` that implements §5 for a caller that has no repository.
- It calls vaultkeeper to sign (§4) instead of signing itself, so its key-provider seam becomes this one use. It
  retains each statement's subject list with its seals.

## §8 Order of work

| Step | Work                                                                                                                                                              | Needs                                                   |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| 1    | Statement build, tree and the pure verifier crate and package (§3, §5.4), with test vectors shared by the Rust and TypeScript engines.                            | Nothing.                                                |
| 2    | Signing a change set against custody alone, with a key that may demand presence on each signature. This already exists as `SigningBackend` with presence-per-use. | Spec 003 §8.2 step 1 (suites, bytes, evidence).         |
| 3    | Route it through the keeper: prepare and sign, the `sign` use with `sign.changeSet` in the context, presence when the key requires it, key roles, audit records.  | Spec 003 §8.2 step 2.                                   |
| 4    | Approval-key and revoke-key creation, pin export, R1 enrollment, and the assurance object.                                                                        | Tracker issues #369 to #372 (spec 002 §8 items 1 to 4). |
| 5    | R2: the local authenticator assertion at step 4.                                                                                                                  | Spec 003 §5 step 4.                                     |
| 6    | attest-it's side (§7).                                                                                                                                            | Steps 1 and 2.                                          |

Steps 1, 2 and 6 give a working flow before the keeper exists, with presence enforced by the backend where the key
has it. **That interim carries no CS2 or CS7 guarantee,** since there is no keeper to build the payload or restrict
the key, and interim statements omit `assurance` and `caller`, which nobody there can vouch for. Step 3 moves the same flow under policy without changing the statement or the seals.

### 8.1 Edits owed to other specs

Each lands in the PR for the step named, as spec 001 §3.5 requires.

| Spec                   | Edit                                                                                                                                                                                                                | Step |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- |
| 003 §7                 | The starter policy allows only ML-DSA, and a classical suite needs a policy opt-in by name. The 2026-12-17 ruling lets the approver name a classical suite for an approval key. State that naming it is the opt-in. | 2    |
| 001 (signing keys)     | The text that classical algorithms are not to be added is superseded for approval keys by the same ruling.                                                                                                          | 2    |
| 001 (signature format) | The detached JWS gains a `typ` header parameter, and the `vk.change-set` and `vk.revocation` formats are added to the surface.                                                                                      | 3    |

## §9 Vocabulary

| Term                   | Meaning                                                                                       | Status         |
| ---------------------- | --------------------------------------------------------------------------------------------- | -------------- |
| **change set**         | Several tool versions reviewed and approved together.                                         | Proposed       |
| **subject**            | One tool version in a change set: an identifier and a content digest.                         | Proposed       |
| **approval statement** | The signed payload that commits to every subject in a change set.                             | Proposed       |
| **seal**               | The per-subject artefact that proves one subject is covered by a statement. attest-it's term. | Existing there |
| **approval key**       | A signing key with the `approve` role, which signs only approval statements (CS7).            | Proposed       |
| **revoke key**         | A signing key with the `revoke` role, which signs only revocation statements (CS7).           | Proposed       |
| **signer pin**         | The `kid`, suite, public key and role a verifier trusts, held outside any repository.         | Proposed       |

This spec does not use "gate" for any part of the decision point, for the reason spec 003 §9 gives.

## §10 Open decisions (owner)

None. The decisions of 2026-12-17 are recorded in §0 and in the sections it names.

## §11 Verification

The step-up approval model of spec 003 (`StepUpApproval.tla`) already covers A1 and A2, and CS1 and CS2 are
instances of them with the prepared payload digest as the request digest. No new model is needed. The
implementation is held to these conformance cases, with shared test vectors for the tree, the proofs and the
statement bytes:

- N subjects produce one backend signature, one reservation and one pair of audit records (CS1). Prepare releases
  nothing and its handle is single-use and expires.
- Reordered input gives the same statement. A duplicate `id`, an id that is not NFC or holds a Cc or Cf code
  point, a missing digest, zero subjects and 4,097 subjects are refused.
- An approval presented for a different payload digest is refused (CS2).
- A tool whose digest changed, a seal presented for another `id`, a seal from another set, a proof with a swapped
  sibling or the wrong length, and a statement edited after signing each fail with the right reason code (§5.2).
- A statement with a duplicate member, a non-canonical byte form or an unknown header parameter is refused.
- A seal under the right key and the wrong suite fails with `suite-mismatch` and is not retried (§5.1).
- A `revoke` key refuses to sign a change set, an `approve` key refuses to sign a revocation, and a seal signed by
  a key holding only `revoke` is refused with `signer-unknown` (CS7, §5.1 step 2).
- A verifier with no network and no keeper verifies a seal (CS4).
- An approval key with no presence setting signs a change set with no human present, and its seal reports
  `perApprovalAction: false` (CS8).
- An approval key with presence on is refused without presence, with the code of its route (§4.2). A revocation
  that does not verify, or that skips a `seq`, is a load error (§5.3).
- A statement claiming an assurance its use did not produce is not signed (§4.2). A verifier that requires an
  assurance refuses an absent one, an unknown `vouchedBy` and a test artifact.
- The Rust and TypeScript engines build the same tree and root from shared vectors.
