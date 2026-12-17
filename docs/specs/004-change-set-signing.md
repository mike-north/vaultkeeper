# Architecture Spec — Change-set signing: one approval, many seals

A person approves a **change set**: several pending tool versions, reviewed together. They touch a key once.
Afterwards each tool in the set has its own **seal**, and a verifier that never held the key can check any one
seal offline. This spec states the contract between the three parties that make that possible, and the rules
vaultkeeper's part of it is held to.

| Party                             | Does                                                                                                                                                                | Never does                             |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| **Caller** (toolfab is the first) | Hashes each tool's content, shows the person the change set and review findings, asks for the approval, and verifies a seal before it runs a tool.                  | Holds or uses the signing key.         |
| **vaultkeeper**                   | Holds the signing key, decides whether this approval may proceed, obtains the person's presence, signs once, records the use.                                       | Reads tool content, or stores seals.   |
| **attest-it**                     | Owns who may sign and which seals exist: it wraps the signed statement into one seal per tool, stores them, records revocations, and offers a local offline verify. | Hashes tool content, or holds the key. |

It builds on [spec 003](003-layer-split.md) (the use flow, the `sign` use, signing suites, evidence) and
[spec 002](002-verifier-visible-assurance.md) (what a verifier may learn about presence). It changes no
committed surface artifact by itself. Each step in §8 that changes a surface carries its own update to spec 001,
as §3.5 of that spec requires.

## §0 Status of each part

**Decided by the owner.**

| Decision                                                                                                                                                                                                                          | Date       | Where       |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- | ----------- |
| The flow: one presence check approves a change set, vaultkeeper signs with a pinned key, attest-it mints one seal per tool, the caller is verify-only.                                                                            | 2026-12-13 | §1          |
| attest-it is owned by the Vaultkeeper project and keeps its reason for existence: signers, seals, verification.                                                                                                                   | 2026-12-14 | §1          |
| The signing key is pinned outside any repository. The approval policy lives in user configuration beside it, for user-level tools only. Project-level tools come later.                                                           | 2026-12-13 | §1, §6      |
| Nothing depends on attest-it's current seal format or on Ed25519, so no backward compatibility is owed.                                                                                                                           | 2026-12-17 | §7          |
| A signing key declares its suite. The default is post-quantum, and a verifier pins the key and its suite.                                                                                                                         | 2026-12-14 | spec 003 §7 |
| Post-quantum is encouraged, not required. Classical hardware keys (YubiKey, Secure Enclave) are supported for approval keys when the person names the suite. Revisit only if pre-quantum cryptography is shown to be compromised. | 2026-12-17 | §6.2        |

**Proposed by this spec.** Everything else: the statement format (§3), the signing use and its rules (§4), the
verification procedure and reason codes (§5), the presence routes (§6) and the order of work (§8). Merging this
spec accepts them as the design to build against. It does not ratify the proposed terms in §9.

**Open.** Listed in §10. Nothing in §1 to §8 depends on how they are answered, except where a section says so.

## §1 The flow (NORMATIVE)

1. The caller hashes each tool version in the change set and builds a list of **subjects**: an identifier and a
   SHA-384 digest each. How the digest is computed is the caller's business and is opaque here.
2. The caller shows the person the subjects and its findings, then asks vaultkeeper to **sign a change set** over
   those subjects (§4).
3. vaultkeeper runs the ordinary use flow (spec 003 §5) once. The person gives presence once, at step 4 or inside
   the backend at step 6. One signature comes back: the **approval statement** (§3).
4. The caller gives the statement and the subjects to attest-it, which returns one seal per subject (§7).
5. Later, to run a tool, the caller computes its digest again and asks attest-it to verify that tool's seal
   against the signer pin (§5). No keeper, no network and no key are involved.

The unit of approval is the change set and the unit of verification is one tool. A statement covers a whole set
and a seal proves one member of it.

## §2 Invariants

- **CS1. One approval, one signature, one use.** Approving a change set of any size is exactly one use in the
  sense of spec 003 §5: one decision, one reservation, one backend signature, one audit record pair. It is never
  N uses.
- **CS2. What you see is what is signed.** The approval is bound to the digest of the exact statement payload
  that is signed (spec 003 A1). The caller's display and the signature cover the same subjects in the same
  order, and the keeper builds the payload from the subjects it was given, not from anything the backend adds.
- **CS3. No content.** Custody and the keeper see subject identifiers and digests, never tool content. The audit
  record carries the statement digest, the subject count and the scope, and never a subject's digest list.
- **CS4. The verifier is self-sufficient.** A seal together with the signer pin is enough to verify. Verification
  never calls a keeper, a backend or the network.
- **CS5. The verifier fails closed.** Any malformed, unrecognised or unverifiable input is a refusal with one
  reason code from the closed set in §5.2. An unrecognised code is a refusal too.
- **CS6. Presence is reported only as forced.** The presence a seal reports is the presence spec 003 CU4 allows:
  an action that was forced for this signature. Anything weaker is reported as the weaker thing (§6).
- **CS7. An approval key signs approvals only.** A key configured as an approval signer signs the formats in §3
  and nothing else, and its JWS `typ` is distinct from any other use of the same suite, so a signature made for
  one purpose cannot be presented for another.

## §3 The approval statement (NORMATIVE, proposed)

### 3.1 Subjects and the tree

A **subject** is `{ id, digest }`.

- `id`: a UTF-8 string of at most 256 bytes. The caller chooses it, for example a tool name and version. Within
  one statement, ids are unique.
- `digest`: the SHA-384 of the tool content as the caller defines it, 48 bytes, written as base64url.

The keeper sorts subjects by `id` (byte order) so that the same set always gives the same statement. It then
builds a binary Merkle tree as in RFC 9162 §2.1, with SHA-384 throughout and with domain separation: a leaf hash
is `SHA-384(0x00 || canonical-subject)` and an inner hash is `SHA-384(0x01 || left || right)`. The canonical form
of a subject is its JSON in the canonicalisation of RFC 8785.

The limit is 4,096 subjects per statement and a larger set is a hard error, not a truncation. The limit exists so
that a seal's proof stays small (at most 12 hashes) and so that one touch cannot silently approve an unreviewable
set.

### 3.2 The statement payload

The statement is a JSON object, canonicalised as above, and it is the payload of a detached compact JWS.

| Member      | Holds                                                                                                                                                                                   |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `v`         | `1`. A verifier that does not know the version refuses (§5.2).                                                                                                                          |
| `typ`       | `vk.change-set`.                                                                                                                                                                        |
| `setId`     | A random identifier for this approval, chosen by the keeper.                                                                                                                            |
| `scope`     | `user`. The value `project` is reserved. A verifier accepts only the scopes its pin is configured for.                                                                                  |
| `root`      | The tree root, base64url.                                                                                                                                                               |
| `count`     | The number of subjects.                                                                                                                                                                 |
| `issuedAt`  | The keeper's clock at step 3.                                                                                                                                                           |
| `notAfter`  | Optional. When present, a verifier refuses the statement after it.                                                                                                                      |
| `kid`       | The signing key's identifier, as spec 001 defines it.                                                                                                                                   |
| `assurance` | The assurance object spec 002 defines for this key (`perApprovalAction`, `vouchedBy`, evidence), taken from the key's enrollment record. Omitted for a key with no enrollment evidence. |

The statement does not list the subjects. They are recoverable only by whoever was given them, and each seal
proves only its own.

The JWS protected header carries `alg` (the key's suite, spec 003 §7), `kid`, and `typ` set to
`vk.change-set+jws`. The signature is made with the key's declared suite. The default is ML-DSA-87.

### 3.3 What a seal must carry

attest-it owns the seal envelope. To be verifiable under §5 it must carry, unaltered: the statement payload, its
detached JWS, the subject `{ id, digest }`, and the inclusion proof (leaf index, tree size and the sibling
hashes). The envelope may add anything else, but a verifier must not need an added member to apply §5.

## §4 The signing use

### 4.1 Request

Signing a change set is a `sign` use (spec 003 §5). Its attempt context gets two additive fields. Per spec 003
§5.5.2 they need no new `contextVersion`.

| Field                | Holds                                                    |
| -------------------- | -------------------------------------------------------- |
| `sign.payloadFormat` | `vk.change-set.v1`.                                      |
| `sign.changeSet`     | `scope`, `count`, `setId`. Never subject ids or digests. |

`sign.payloadDigest` is the SHA-384 of the canonical statement payload, so the approval is bound to what is
signed (CS2). A policy can then say things such as: the format is a change set, the scope is `user`, the count is
at most 200. A policy answers allow or deny only (spec 003 §5.5.1).

### 4.2 Presence

Spec 003 gives step-up to the floor and to requirements the lease or key carries, not to the policy expression.
So whether this approval needs presence is declared on the **approval key**, in the keeper's configuration, as
"presence on every use". The floor enforces it: a use that cannot prove presence is refused with
`presence-unavailable` or `presence-not-proven`. Where that declaration lives is specified with the keeper's
configuration (spec 003 §8.2 step 2) and is open here (§10).

A change set is signed with no lease. A lease would let a second approval ride on the first one's presence, and
the point of this flow is that each approval is its own act. Operation-bound leases for signing (#349) are not
needed: the digest binding in CS2 does what they were meant to do.

### 4.3 What the person is shown

The approval is shown by the caller, which has the findings. The keeper's own prompt, where it shows one, names
the scope, the count and a short form of the statement digest, and the caller shows the same short form. A touch
on a device that cannot display anything (a YubiKey) proves that a person touched it, and does not prove they
read the screen. **The caller's display is therefore a trusted component of the approval** and a verifier that
cares must pin the caller as well. This spec does not remove that assumption.

### 4.4 Audit

The keeper writes the two records of spec 003 KP4. They hold the statement digest, scope, count, `setId`, the
decision and reason, the policy digest and the presence evidence summary. They hold no subject.

## §5 Verification (NORMATIVE, proposed)

### 5.1 Procedure

A verifier is given a seal, the digest it computed for the tool, and its configuration: the pinned `kid`, public
key and suite, the scopes it accepts, a revocation list and the time. It does these in order and stops at the
first refusal.

1. The seal has every member §3.3 requires and the statement `v` and `typ` are known.
2. The JWS header `alg` equals the pinned suite, `kid` equals the pinned `kid` and `typ` is `vk.change-set+jws`.
3. The JWS verifies over the statement payload under the pinned public key.
4. `scope` is one the verifier accepts. `notAfter`, if present, is in the future.
5. The inclusion proof leads from the leaf for `{ id, digest }` to `root`, and the tree size equals `count`.
6. The subject digest equals the digest the verifier computed for the tool now.
7. The pair (`setId`, subject `id`) and the statement are not on the revocation list.
8. If the verifier's configuration demands an assurance (for example `perApprovalAction`), the statement's
   `assurance` meets it (spec 002).

A seal whose signature verifies under a suite other than the pinned one is refused at step 2. It is never
re-tried under another suite.

### 5.2 Reason codes

The closed set: `seal-malformed`, `unsupported-version`, `signer-unknown`, `suite-mismatch`,
`signature-invalid`, `scope-not-accepted`, `expired`, `proof-invalid`, `digest-mismatch`, `revoked`,
`assurance-insufficient`. A refusal carries exactly one. attest-it maps them onto its own failure classes and
its schema version moves with the mapping.

### 5.3 Revocation

A revocation is a second statement type, `vk.revocation`, signed by the same approval key under the same pin,
naming `setId` and, optionally, subject ids, with `issuedAt`. A verifier holds revocations in its configuration
and refuses at step 7 anything they name. Offline, revocation is only as fresh as the list the verifier holds.
A **compromised key** is not handled by revocation but by the person removing the pin, which makes every seal
under it fail at step 2. Whether signing a revocation needs presence is open (§10).

## §6 Pinning and presence routes

### 6.1 The pin

`vaultkeeper key create` for an approval key prints a **signer pin**: `kid`, suite and public key. The person
places it in the verifier's user configuration, outside any repository, beside the approval policy. A repository
cannot change it, which is the property that the in-repo policy of attest-it cannot give (§7).

### 6.2 Two honest routes to "touch once"

A post-quantum signature cannot be forced by a touch in most hardware today, so this spec names two routes and
does not blur them. As of 2026-12-17 Yubico offers ML-DSA for FIDO2 and PIV only in a beta that its own page
says is not for production use, and Apple documents ML-DSA in CryptoKit without saying whether a Secure Enclave
key can hold it. Both facts should be rechecked when the work starts.

| Route                   | Key                                                                                                                                                                                                                                                                | Presence                                                                                            | A verifier learns                                                                                                                                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| **R1. Hardware-forced** | A key generated in and bound to a device that demands a touch or biometric for every signature: a YubiKey or a Secure Enclave key. Today that means a classical suite (P-256), which the person selects by naming the suite when the key is created (spec 003 §7). | Forced by the device for this signature.                                                            | `perApprovalAction: true` and the party that vouches (spec 002), with the enrollment chain.                                                       |
| **R2. Keeper-gated**    | A post-quantum key held in custody.                                                                                                                                                                                                                                | A local authenticator assertion collected at step 4, bound to the request digest (spec 003 A1, A2). | That the keeper required an assertion. The key itself was not locked behind the touch, so malware that can read the backend can sign without one. |

R1 is the stronger claim and uses a classical suite for that key. R2 keeps the post-quantum default and claims less.

Post-quantum suites are the default and the recommendation, and nothing here removes a classical suite. The owner's ruling (2026-12-17) is that the product is not limited to post-quantum until pre-quantum cryptography is actually shown to be compromised. Hardware that holds a post-quantum key (Yubico's beta, Apple's CryptoKit) moves a key from R2 to R1 without any change to this contract, because the suite is a property of the key and the pin (spec 003 §7).
The seal says which route made it, through `assurance`, and the verifier's configuration chooses what it
accepts. The default recommended here is R1 where a device is enrolled and R2 otherwise.

## §7 What this means for attest-it

Recorded here so that the contract is complete. attest-it's own spec governs how it is done.

- It adopts spec 003 §7: seals are signed under the signer's suite, defaulting to ML-DSA-87, and it stops
  being Ed25519-only. Because nothing uses it yet, the seal format and `API_SCHEMA_VERSION` can change freely.
- Seals are no longer one per gate fingerprint derived from globs. A seal is the per-tool form in §3.3, made from
  a caller-supplied digest. The glob-based fingerprint stays for its existing in-repository use if the owner
  wants it to.
- The signer pin and policy live in a user-level trust anchor outside any repository. Its existing
  `trustedPolicyPath` support is the starting point.
- It adds revocation (§5.3) and a `verifySeal` that implements §5 for a caller that has no repository.
- It calls vaultkeeper to sign (§4) instead of signing itself, so its key-provider seam becomes this one use.

## §8 Order of work

| Step | Work                                                                                                                                                            | Needs                                           |
| ---- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| 1    | Statement build, tree and the pure verifier (§3, §5), with test vectors shared by the Rust and TypeScript engines.                                              | Nothing.                                        |
| 2    | Signing a change set against custody alone, using a key that demands presence on each signature. This already exists as `SigningBackend` with presence-per-use. | Spec 003 §8.2 step 1 (suites, bytes, evidence). |
| 3    | Route it through the keeper: the `sign` use with `sign.changeSet` in the context, presence from the approval key, audit records.                                | Spec 003 §8.2 step 2.                           |
| 4    | Approval-key creation, pin export, R1 enrollment, and the assurance object.                                                                                     | Spec 002 #369 to #372.                          |
| 5    | R2: the local authenticator assertion at step 4.                                                                                                                | Spec 003 step 4 of the use flow.                |
| 6    | attest-it's side (§7).                                                                                                                                          | Steps 1 and 2.                                  |

Steps 1, 2 and 6 give a working flow with presence enforced by the backend before the keeper exists. Step 3
moves the same flow under policy without changing the statement or the seals.

## §9 Vocabulary

| Term                   | Meaning                                                                                       | Status         |
| ---------------------- | --------------------------------------------------------------------------------------------- | -------------- |
| **change set**         | Several tool versions reviewed and approved together.                                         | Proposed       |
| **subject**            | One tool version in a change set: an identifier and a content digest.                         | Proposed       |
| **approval statement** | The signed payload that commits to every subject in a change set.                             | Proposed       |
| **seal**               | The per-subject artefact that proves one subject is covered by a statement. attest-it's term. | Existing there |
| **approval key**       | A signing key configured to sign only approval statements and revocations (CS7).              | Proposed       |
| **signer pin**         | The `kid`, suite and public key a verifier trusts, held outside any repository.               | Proposed       |

This spec does not use "gate" for any part of the decision point, for the reason spec 003 §9 gives.

## §10 Open decisions (owner)

| #   | Question                                                                                               | Recommendation                                                                               | What waits on it |
| --- | ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------- | ---------------- |
| 1   | Where does the pure verifier (§5) live, so that a caller needs neither a keeper nor custody to use it? | A small crate and package with no workspace dependency, published for attest-it and callers. | §8 step 1        |
| 2   | Does signing a revocation need presence, and how fresh must a verifier's list be?                      | Presence, as for approval. A compromised key is handled by unpinning.                        | §5.3             |
| 3   | Where is "presence on every use" declared for a key?                                                   | In the keeper's configuration beside the policy document, enforced by the floor.             | §4.2, step 3     |
| 4   | Is 4,096 the right subject limit, and should the keeper's own prompt list subjects when there are few? | Keep 4,096. List up to 10 subjects.                                                          | §3.1, §4.3       |
| 5   | Does attest-it's seal envelope get its own spec in its repository?                                     | Yes, a short one that cites §3.3 and §5.                                                     | §8 step 6        |

## §11 Verification

The step-up approval model of spec 003 (`StepUpApproval.tla`) already covers A1 and A2, and CS1 and CS2 are
instances of them with the statement digest as the request digest. No new model is needed. The implementation is
held to these conformance cases:

- N subjects produce one backend signature, one reservation and one pair of audit records (CS1).
- Reordered input gives the same statement. A duplicate `id`, a missing digest and 4,097 subjects are refused.
- An approval presented for a different statement digest is refused (CS2).
- A tool whose digest changed, a seal from another set, a proof with a swapped sibling and a statement edited
  after signing each fail with the right reason code (§5.2).
- A seal under the right key and the wrong suite fails with `suite-mismatch` and is not retried (§5.1).
- A key configured as an approval signer refuses any other payload format (CS7).
- A verifier with no network and no keeper verifies a seal (CS4).
- The Rust and TypeScript engines build the same tree and root from shared vectors.
