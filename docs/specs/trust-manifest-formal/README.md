# Formal model of the trust manifest

`TrustManifest.tla` models the approved executable hashes in
`trust-manifest.json`, the native/TypeScript/WASM writer protocol, trust
verification before execution, crash durability, and abandoned writer locks.
All code references on this page are pinned to commit
`d97dab321e335131be08a8047d6d1ace94db85a5`.

The model starts from the code rather than an intended atomic API. It keeps
hashing, unlocked first-use consultation, locked reload, candidate preparation,
temporary-file write, rename, lock release, success reporting, command launch,
process crash, PID reuse, and storage crash as separate actions. For TypeScript
`exec`, the asserted caller identity and the separately spawned command are
different model values; there is no same-path replacement action.

## Layer-split scope

The layer-split design keeps this subject. Its keeper owns a pin set of
approved executable hashes, and records first use only after the operation
succeeds (`docs/specs/003-layer-split.md:201-212`). The same document says that
the pin set's seal is still unsettled (`docs/specs/003-layer-split.md:156-162`),
so sealing is a stated precondition below rather than an invented mechanism.

This model deliberately skips the vault key, `keys.enc`, key rotation and grace
periods, JWE tokens, the blocklist, token-state multi-writer rules, and the old
`tid` trust-tier wire forms. The layer-split design says those will be deleted
(`docs/specs/003-layer-split.md:478-486`). The TypeScript implementation
remains in scope at the pinned revision: replacing its internals and later
retiring its CLI are future work (`docs/specs/003-layer-split.md:529-542`).

## Properties

| Id | TLA+ invariant | Required meaning |
|---|---|---|
| P1 | `ExactBytesTrusted` | A command admitted as trusted receives the secret only when its bytes are the user-approved checked identity, not merely when an asserted caller is approved. |
| P2 | `SuccessfulChangesRemain` | For non-conflicting hashes, every approval whose caller observed success remains present, and every revocation whose caller observed success remains absent, through concurrent writers, ordinary I/O failure, and crash recovery. |
| P3 | `NoStuck`; `AbandonedHolderEventuallyCleared` | A later call never faces a live-but-finished or abandoned holder that the protocol cannot clear, and fair recovery eventually removes every recoverable abandoned marker encountered by a waiter. |

Every configuration includes `NoStuck`. TLC stops at the first invariant
violation, so a failing row establishes only the reported violation and its
counterexample prefix; it does not establish the other listed invariants or the
temporal property. Companion configurations omit an expected P1 or P2 failure
where checking those independent obligations matters. No companion omits
`NoStuck`, so the two P3 negatives make no additional recovery claim.

`EnableRevoker` is a scope switch rather than a protection. It is false in
every configuration intended to witness current code and true only in the
hardened future protocol and the hypothetical revocation pair.

## Preconditions

- SHA-384 is treated as collision resistant: a hash identifies the executable
  bytes that produced it.
- “Approved by the user” means the approval authority selected those bytes.
  The model does not formalize prompt authenticity or the unsettled pin-set
  seal. An untrusted same-user process that can rewrite both the manifest and
  its trust anchor is outside this protocol, as the layer-split threat statement
  already records (`docs/specs/003-layer-split.md:123-152`).
- P1 applies to the TypeScript `exec` manifest decision. Native `run` passes
  `executable_identity: None`, makes no trust decision, and therefore supplies
  no P1 evidence. Explicit development bypasses are not modeled as trusted
  decisions.
- P2 begins when the public operation returns success or the CLI exits zero.
  A write or rename that reports an error need not take effect. Atomic rename
  prevents a torn visible manifest; durability is a separate obligation.
- P2 is deliberately limited to non-conflicting mutations. Approval actors add
  their own hashes while `Revoker` removes `InitialHash`, so the finite model
  never approves and revokes the same hash. It therefore makes no claim that
  two opposite successful operations on one hash can both remain true; a
  future revocation protocol must define an ordering rule before that case can
  be added.
- P3 assumes later calls continue, the config directory remains accessible,
  and filesystem operations eventually return. Deliberate lock-path corruption
  and denial of service by another user are outside the model.
- All cooperating processes run the pinned revision. Older releases that write
  without the shared lock are not pinned writers and are not modeled.
- The passing configuration assumes no approval is revoked between trust check
  and command launch. Its immutable `ApprovedByUser` set does not model that
  race; `Revoker` exercises publication and P2 only.
- The finite exploration permits one storage crash and one trusted use. It also
  assumes a successful `WriteTemporary` has made the complete staged candidate
  durable; `DurablePublication` then governs the replacement directory entry.

## Runtime coverage at the pinned revision

| Runtime | Explicit approval | First-use writer | Trust decision before command launch | Trust revocation |
|---|---|---|---|---|
| Native | `approve` hashes, then calls `approve_manifest_hash` | Core `setup` stages and later commits TOFU | None. `run` supplies `executable_identity: None`; it is outside the execution configuration. | None |
| TypeScript | CLI `approve` calls `approveExecutable` | `setup` commits TOFU after mint succeeds | `exec` hashes the asserted `--caller`, then gives the secret to a distinct command after `--`. Nothing authenticates the assertion as the invoking process or checks the command receiving the secret. | None |
| WASM Node host | None | WASM `setup` uses the Rust core and host lock | No command-launch path in the WASM SDK | None |

Accordingly, `ExplicitApprovalWriters` is `{Native, TypeScript}` and
`FirstUseWriters` is `{Native, TypeScript, Wasm}` in every configuration. The
model does not invent a WASM explicit-approval path. `HashForTrust`,
`CheckManifest`, and `RunCommandWithSecret` model only TypeScript `exec`:
`checkExecutableTrust` hashes the resolved `--caller` path
(`packages/vaultkeeper/src/vault.ts:1431-1437`), while the CLI help defines that
argument as the invoking script rather than the wrapped command
(`packages/cli/src/commands/exec.ts:198-203`). The CLI trusts the assertion at
`packages/cli/src/commands/exec.ts:327-364` and later spawns `command[0]` with
the secret at `packages/cli/src/commands/exec.ts:440-451`.

The existing TypeScript CLI command named `verify` is not a trust-manifest
check: it verifies a detached signature against a supplied public key and stdin
payload (`packages/cli/src/commands/verify.ts:53-61` and
`packages/cli/src/commands/verify.ts:140-160`). It neither hashes an executable
nor reads the manifest, so it is excluded. The manifest-aware `trust status`
verification command is designed but not implemented at the pinned revision
(`docs/specs/001-surface-governance.md:31`). The model's execution decision is
the implemented `checkExecutableTrust` used by TypeScript `exec`; core trust
verification used by setup remains evidence for the first-use writer path.

The pinned revision has no trust-revocation command or library method. The
future surface is only designed (`docs/specs/001-surface-governance.md:215`). `Revoker` is
therefore an unattributed specification actor: it makes the required
revocation half of P2 checkable without falsely assigning that path to a
runtime. `TrustManifest_merge_only_revoke.cfg` demonstrates why such a future
operation cannot be implemented by passing a reduced snapshot to a current
merge-only `saveManifest`/`save_manifest` helper. In TypeScript,
`updateManifest` is instead an internal locked replacement primitive
(`packages/vaultkeeper/src/identity/manifest.ts:108-152`); only `saveManifest`
has the merge-only helper contract
(`packages/vaultkeeper/src/identity/manifest.ts:154-177`).

## Current status

The existing shared writer lock provides the serialization protection modeled
by `SerializeWriters = TRUE` for cooperating pinned writers. The pinned code
does not yet provide the complete passing protocol:

- TypeScript `exec` trusts an unauthenticated caller assertion and does not
  check the distinct command receiving the secret; native `run` makes no trust
  decision at all;
- manifest publication does not guarantee the directory entry is durable
  before success on every supported filesystem/host;
- native and Node lock release swallow owner-marker deletion failure, so a
  successful writer can leave its live process blocking later writers until
  that process exits;
- crash recovery judges marker ownership by PID liveness, not process
  incarnation; and
- there is no trust-revocation operation, while the approval-only save helpers
  intentionally merge approvals and cannot remove a hash.

`ExecutionBoundLauncher` is a future requirement, just as `Revoker` is a future
actor: it means the checked identity, rather than an unrelated command, is the
only process that can receive the secret. `ReliableLockRelease` likewise means
release cannot finish while a live, finished owner still occupies the canonical
lock path. `TrustManifest_ok.cfg` is therefore the required hardened protocol,
not a claim that the pinned code already passes all three properties.

## Run

TLC 2.16 and Java 11 or later are required. From this directory:

```sh
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -deadlock -workers 1 \
  -metadir "$TMPDIR/tlc-tm-ok" \
  -config TrustManifest_ok.cfg TrustManifest.tla
```

Use a distinct metadata directory and replace the configuration filename for
another row. TLC metadata belongs outside the repository.

## Observed results

All rows were run on 2026-12-17 with TLC 2.16 and one worker. These are only the
results actually observed.

| Configuration | Protection disabled and scope | Observed result |
|---|---|---|
| `TrustManifest_ok.cfg` | All six protections enabled; hypothetical revoker included | Pass: 6,039,419 generated states; 2,116,619 distinct states; depth 42 |
| `TrustManifest_no_run_binding.cfg` | `ExecutionBoundLauncher = FALSE`; current TypeScript execution path; revoker excluded | First violation: `ExactBytesTrusted`; 343 generated states; 157 distinct states; depth 5 |
| `TrustManifest_no_run_binding_companion.cfg` | Same switch; omits `ExactBytesTrusted` | Pass: 280,311 generated states; 102,450 distinct states; depth 35 |
| `TrustManifest_no_writer_lock.cfg` | `SerializeWriters = FALSE`; current approval writers; revoker excluded | First violation: `SuccessfulChangesRemain`; 25,627 generated states; 7,429 distinct states; depth 15 |
| `TrustManifest_no_writer_lock_companion.cfg` | Same switch; omits `SuccessfulChangesRemain` | Pass: 291,133 generated states; 85,140 distinct states; depth 35 |
| `TrustManifest_no_durable_publish.cfg` | `DurablePublication = FALSE`; current approval writer; revoker excluded | First violation: `SuccessfulChangesRemain`; 5,709 generated states; 2,033 distinct states; depth 10 |
| `TrustManifest_no_durable_publish_companion.cfg` | Same switch; omits `SuccessfulChangesRemain` | Pass: 449,024 generated states; 165,435 distinct states; depth 36 |
| `TrustManifest_pid_only_owner.cfg` | `ExactOwnerIdentity = FALSE`; current approval holder and waiter; revoker excluded | First violation: `NoStuck`; 1,521 generated states; 603 distinct states; depth 8 |
| `TrustManifest_swallowed_release.cfg` | `ReliableLockRelease = FALSE`; current native/Node release and current approval waiter; revoker excluded | First violation: `NoStuck`; 4,914 generated states; 1,771 distinct states; depth 10 |
| `TrustManifest_merge_only_revoke.cfg` | `DedicatedRevocation = FALSE`; hypothetical revoker included | First violation: `SuccessfulChangesRemain`; 7,643 generated states; 2,511 distinct states; depth 8 |
| `TrustManifest_merge_only_revoke_companion.cfg` | Same switch; omits `SuccessfulChangesRemain` | Pass: 4,696,990 generated states; 1,549,280 distinct states; depth 42 |

For a negative row, “first violation” is intentionally narrower than “the
configuration checked everything else.” Only the passing and companion rows
completed their state spaces and temporal checks without an error.

## Counterexamples and smallest fixes

### Asserted caller is not the command receiving the secret

User-level interleaving:

1. The manifest contains the user-approved hash of script A.
2. A TypeScript `exec` invocation asserts `--caller A`; the CLI hashes A and
   reports a manifest match. Nothing authenticates A as the invoking process.
3. The same invocation names unapproved command B after `--`.
4. The CLI retrieves the secret and spawns B with it. Nothing hashes B or
   relates B to the trust decision about asserted caller A.

The TypeScript library hashes and loads the manifest at
`packages/vaultkeeper/src/vault.ts:1431-1437`. The CLI accepts that result at
`packages/cli/src/commands/exec.ts:95-103`, performs the secret operations, then
spawns `command[0]` at `packages/cli/src/commands/exec.ts:440-451`; its help
explicitly distinguishes asserted caller A from command B at
`packages/cli/src/commands/exec.ts:198-203`. This is the current contract, not a
same-path replace race. Native `run` supplies no executable identity at
`crates/vaultkeeper-cli/src/main.rs:711-723`, so it makes no trust decision and
is not evidence for either side of this execution configuration.

Future requirement: an execution-bound launcher must authenticate the identity
that is allowed to receive the secret and launch that same identity. A second
pathname check would not establish that binding. The model names this future
mechanism `ExecutionBoundLauncher`; it is not attributed to a pinned runtime.

### Writer serialization removed

User-level interleaving:

1. Two current approval operations load the same manifest independently.
2. Each prepares a complete replacement containing its own new hash.
3. The first publishes and reports success. The second then publishes its stale
   replacement, omitting the first operation's hash; it can report success too.
4. A later use of the lost approval sees no matching hash and returns to the
   approval-required path (prompting again on a TTY). The persistence property
   fails, but access fails safe.

This configuration sets `EnableRevoker = FALSE`; its counterexample contains
no revocation. The present code already contains the required protection: every
mutation uses the same physical-directory writer lock and reloads after
acquiring it. Rust does that at
`crates/vaultkeeper-core/src/identity/manifest.rs:78-97` and
`crates/vaultkeeper-core/src/identity/manifest.rs:121-143`; TypeScript does it
at `packages/vaultkeeper/src/identity/manifest.ts:108-152`. The native and Node
hosts share the populated-directory acquisition protocol at
`crates/vaultkeeper-cli/src/host/trust_lock.rs:47-98` and
`packages/vaultkeeper-wasm/host/trust-lock.js:59-115`.

The fail-safe consequence follows from the current TypeScript read path:
an absent hash returns `trusted: false` at
`packages/vaultkeeper/src/vault.ts:1447-1456`, and the CLI requires approval or
fails non-interactively at `packages/cli/src/commands/exec.ts:100-146`.

Requirement for any new writer, including a future revoker: use that existing
lock and locked reload. Never publish a snapshot obtained before lock
acquisition.

### Rename reported before crash durability

User-level interleaving:

1. A current approval writes a temporary manifest and atomically renames it
   over the old one.
2. Lock release and the approval operation report success.
3. A storage or power crash occurs before the renamed directory entry is
   durable.
4. Recovery exposes the old manifest without the approved hash. A later use
   returns to the approval-required path (prompting again on a TTY), so the
   lost approval fails safe rather than disclosing a secret to an unapproved
   identity.

This configuration sets `EnableRevoker = FALSE`; the lost change is an approval
reachable through current writer paths, not a hypothetical revocation.

Rust stages and renames at
`crates/vaultkeeper-core/src/identity/manifest.rs:146-181`; the native host's
outer `rename_file` is only `std::fs::rename` at
`crates/vaultkeeper-cli/src/host.rs:1793-1813`. TypeScript writes and renames at
`packages/vaultkeeper/src/identity/manifest.ts:179-206` without a file or
directory sync. The WASM Node host can sync staged file bytes but explicitly
tolerates unavailable sync at `packages/vaultkeeper-wasm/src/node-host.ts:510-534`,
and its manifest replacement rename at
`packages/vaultkeeper-wasm/src/node-host.ts:1031-1048` does not sync the parent
directory.

Smallest fix: flush the complete temporary file, rename it, flush the containing
directory, and only then release/report success. A host that cannot provide
those durability steps must return an error or explicitly decline the durable
manifest capability; silently tolerating an unavailable flush cannot establish
P2.

### Release cleanup failure leaves a live owner

User-level interleaving:

1. A native or Node-hosted approval acquires the populated-directory lock,
   publishes its manifest candidate, and reaches lock release.
2. Deleting the owner marker fails. Native `TrustLock::drop` ignores the
   failure; the Node release callback catches it and returns. The approval can
   still report success while the process remains alive.
3. A later current approval encounters the retained marker. Recovery sees the
   recorded PID as live and leaves the marker in place, so each acquisition
   waits until its deadline and fails.
4. Only after the original process exits can recovery classify the marker as
   abandoned and remove it (subject separately to the PID-incarnation rule).

Native release attempts the marker deletion only once and gates directory
removal on its success at
`crates/vaultkeeper-cli/src/host/trust_lock.rs:16-21`. The shared Node release
callback returns immediately after `unlinkSync` fails at
`packages/vaultkeeper-wasm/host/trust-lock.js:96-110`; the TypeScript library
invokes it in `finally` at
`packages/vaultkeeper/src/identity/manifest.ts:139-151`. The WASM guard also
discards any callback exception at
`crates/vaultkeeper-wasm/src/wasm_impl.rs:521-531`.

Smallest protocol fix: release must not complete while a live, finished owner
still occupies the canonical lock path. Retire that populated directory from
the canonical path with an owner-unique atomic rename before best-effort marker
cleanup. If retirement itself fails, the failure cannot be suppressed while
the owner process continues; release must retry or take a fatal path. The
passing model names this obligation `ReliableLockRelease` and allows cleanup of
only the retired path to remain best effort.

### PID reuse leaves a crashed marker permanently live

User-level interleaving:

1. A process publishes the populated lock directory and crashes while holding
   it.
2. The operating system reuses its PID for an unrelated long-lived process.
3. A later approval encounters the marker.
4. Recovery probes the PID, sees a live process, and conservatively leaves the
   crashed owner's marker forever.

Native marker creation records `PID-nonce` at
`crates/vaultkeeper-cli/src/host/trust_lock.rs:62-80`, but recovery parses the
PID and decides solely from PID liveness at
`crates/vaultkeeper-cli/src/host/trust_lock.rs:115-163`. The Node implementation
has the same rule at `packages/vaultkeeper-wasm/host/trust-lock.js:16-56` and
`packages/vaultkeeper-wasm/host/trust-lock.js:71-92`. The ten-second acquisition
deadline merely makes each call fail; it does not make the live reused PID
reclaimable.

Smallest fix: record and validate a process incarnation, not just its numeric
PID—for example boot/session identity plus process start identity—on every
supported host. If exact incarnation cannot be established, safe bounded
takeover also needs a fencing token checked at publication; age alone would let
the original live holder publish after takeover.

The native publication lock is existing project precedent, not a speculative
mechanism. Its marker records PID, owner scope, and process identity at
`crates/vaultkeeper-cli/src/publication_lock.rs:83-92`; Linux uses process start
time and macOS uses a normalized start-time probe at
`crates/vaultkeeper-cli/src/publication_lock.rs:389-415`. Reclamation compares
the recorded incarnation with the current process at
`crates/vaultkeeper-cli/src/publication_lock.rs:463-497`.

### Merge-only save used as revocation

User-level interleaving:

1. The manifest contains approved hash A.
2. A future revoke caller constructs a snapshot with A omitted and passes it to
   an existing approval-only save helper.
3. The helper merges only incoming approvals into the current manifest, so the
   omitted A remains.
4. The save returns success; if the caller reports revocation success, P2 is
   already false without concurrency or crash.

Rust documents and implements approval-only merge at
`crates/vaultkeeper-core/src/identity/manifest.rs:72-98`. TypeScript
`saveManifest` does the same at
`packages/vaultkeeper/src/identity/manifest.ts:154-177`, but its internal
`updateManifest` callback is a locked replacement primitive at
`packages/vaultkeeper/src/identity/manifest.ts:108-152`. Neither runtime has a
trust-revoke entry point at the pinned revision.

Smallest fix: add a dedicated lock-scoped revocation mutation that reloads the
current manifest, removes exactly the authorized namespace/hash, publishes the
result durably, and reports success only afterward. Keep the existing helper
approval-only (and name/document it that way); changing it back to replacement
save would reintroduce lost updates for stale approval snapshots.

The model's `Revoker` follows that contract: `PrepareMutation` derives a
candidate from its locked snapshot and `Publish` publishes that same candidate,
exactly like every other writer. With `DedicatedRevocation = FALSE`, candidate
preparation instead models the omission-insensitive result of misusing an
approval-only save helper.

## Action-to-code mapping

| Model action | Pinned behavior |
|---|---|
| `BeginExplicitApproval`, `HashExplicitApproval` | Native CLI hashes before approval at `crates/vaultkeeper-cli/src/main.rs:1236-1259`; TypeScript CLI enters `approveExecutable` at `packages/cli/src/commands/approve.ts:76-86`, which hashes at `packages/vaultkeeper/src/vault.ts:1401-1406` |
| `HashFirstUseApproval`, `ConsultUnlockedManifest` | Rust hashes then loads at `crates/vaultkeeper-core/src/identity/trust.rs:142-150`; TypeScript does so at `packages/vaultkeeper/src/identity/trust.ts:88-97` |
| `CompleteGatedOperation` | Trust persistence is deferred until the gated operation succeeds at `crates/vaultkeeper-core/src/identity/trust.rs:18-27` and `packages/vaultkeeper/src/vault.ts:716-762` |
| `AcquireWriterLock`, `PrepareMutation` | Rust locked reload/conflict/merge at `crates/vaultkeeper-core/src/identity/trust.rs:81-105`; TypeScript at `packages/vaultkeeper/src/identity/trust.ts:184-201` |
| `WriteTemporary`, `Publish` | Rust temp write/rename at `crates/vaultkeeper-core/src/identity/manifest.rs:146-181`; TypeScript at `packages/vaultkeeper/src/identity/manifest.ts:179-206` |
| `ReleaseAfterPublish`, `ReportSuccess` | Rust guard lifetime is coupled to `LockedManifest` at `crates/vaultkeeper-core/src/identity/manifest.rs:113-143`; TypeScript releases in `finally` before returning at `packages/vaultkeeper/src/identity/manifest.ts:126-151` |
| `FailLockRelease`, `ExitWithRetainedLock` | Native marker-deletion failure is ignored at `crates/vaultkeeper-cli/src/host/trust_lock.rs:16-21`; Node catches and returns at `packages/vaultkeeper-wasm/host/trust-lock.js:96-110`; WASM discards a thrown callback value at `crates/vaultkeeper-wasm/src/wasm_impl.rs:521-531` |
| WASM first-use writer | WASM `setup` reaches core at `crates/vaultkeeper-wasm/src/wasm_impl.rs:1894-1947`; the bridge requires and retains the host release callback at `crates/vaultkeeper-wasm/src/wasm_impl.rs:721-748` |
| `CrashLockHolder`, `RecoverAbandonedLock` | Native recovery at `crates/vaultkeeper-cli/src/host/trust_lock.rs:115-163`; Node recovery at `packages/vaultkeeper-wasm/host/trust-lock.js:16-56` |
| `HashForTrust`, `CheckManifest` | TypeScript `exec` checks the asserted caller through `checkExecutableTrust` at `packages/cli/src/commands/exec.ts:95-103` and `packages/vaultkeeper/src/vault.ts:1431-1456` |
| `RunCommandWithSecret` | TypeScript `exec` spawns the distinct command with the secret at `packages/cli/src/commands/exec.ts:440-451` |
| `BeginRevocation`, revoker `PrepareMutation` | Future requirement only; the pinned revision has no revocation entry point. The prepared candidate is published through the same `Publish` action as approval writers. |

## Model switches

| Constant | Meaning |
|---|---|
| `ExecutionBoundLauncher` | Future requirement that only the authenticated, checked identity can receive the secret; false models TypeScript's asserted-caller/distinct-command split. |
| `SerializeWriters` | Every mutation acquires the shared physical-directory lock and reloads before preparing a replacement. |
| `DurablePublication` | After the assumed durable staged-file write, the replacement directory entry survives the modeled storage crash before success can be reported. |
| `ExactOwnerIdentity` | Recovery can distinguish the crashed owner process from a later process that reused its PID. |
| `ReliableLockRelease` | Release cannot finish while a live, finished owner remains at the canonical lock path; cleanup after the path is retired may be best effort. |
| `DedicatedRevocation` | Revocation is an explicit removing mutation, not an attempted omission passed through approval-only merge. |
| `EnableRevoker` | Scope switch for the hypothetical actor; false in every current-code configuration and true only for the hardened protocol and hypothetical revocation configurations. |

## Limits

- The manifest is one set of hashes. Multiple namespaces, hash order, trust
  tiers, JSON validation, and duplicate suppression do not affect the checked
  interleavings and are abstracted away.
- Each native, TypeScript, and WASM actor performs at most one approval. The
  abstract revoker performs at most one revocation, and the model permits one
  storage crash and one trusted execution. TLC exhaustively explores that
  finite abstraction, not an unbounded deployment.
- The model represents first-use conflict reclassification as a fresh locked
  load and delta preparation. It does not model Sigstore because the pinned
  implementations always fall through for arbitrary executables.
- Atomic rename is assumed for the built-in native and Node hosts. A custom
  WASM host that violates the host contract is outside the model.
- The passing execution configuration assumes a future launcher can bind the
  checked identity to the secret recipient. It does not prescribe a launch
  primitive. Interpreter, dynamic-library, plugin, and environment identity
  require separate policy.
- Approval revocation between `CheckManifest` and `RunCommandWithSecret` is
  outside P1. `ApprovedByUser` is immutable; `Revoker` exercises P2 only.
- A storage crash rolls the manifest back to the last durable publication. The
  model does not predict which filesystems lose a particular rename; it checks
  the protocol consequence when durability was not established. It assumes the
  complete staged candidate bytes were already made durable before rename.
- Acquisition-candidate cleanup, retry sleep, the ten-second deadline, exact
  filesystem error codes, and symlink-retarget protection are omitted. Release
  marker deletion failure is modeled without selecting a particular error
  code. None of those details distinguishes a crashed process from an
  unrelated live process with the same PID. All manifest I/O is assumed to
  stay in the physical directory returned by the acquired lock, matching the
  pinned behavior.
