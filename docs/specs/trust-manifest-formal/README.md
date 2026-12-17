# Formal model of the trust manifest

`TrustManifest.tla` models the approved executable hashes in
`trust-manifest.json`, the native/TypeScript/WASM writer protocol, trust
verification before execution, crash durability, and abandoned writer locks.
All code references on this page are pinned to commit
`d97dab321e335131be08a8047d6d1ace94db85a5`.

The model starts from the code rather than an intended atomic API. It keeps
hashing, unlocked first-use consultation, locked reload, temporary-file write,
rename, lock release, success reporting, executable replacement, execution,
process crash, PID reuse, and storage crash as separate actions.

## Layer-split scope

The layer-split design keeps this subject. Its keeper owns a pin set of
approved executable hashes, and records first use only after the operation
succeeds (`docs/specs/003-layer-split.md:201-212`). The same document says that
the pin set's seal is still unsettled (`docs/specs/003-layer-split.md:156-162`),
so sealing is a stated precondition below rather than an invented mechanism.

This model deliberately skips the vault key, `keys.enc`, key rotation and grace
periods, JWE tokens, the blocklist, token-state multi-writer rules, and the old
`tid` trust-tier wire forms. The layer-split design says those will be deleted
(`docs/specs/003-layer-split.md:478-486`). The TypeScript implementation remains
in scope at this HEAD: replacing its internals and later retiring its CLI are
future work (`docs/specs/003-layer-split.md:529-542`).

## Properties

| Id | TLA+ invariant | Required meaning |
|---|---|---|
| P1 | `ExactBytesTrusted` | An execution admitted as trusted uses bytes the user approved, not merely bytes formerly read through the same path. |
| P2 | `SuccessfulChangesRemain` | Every approval whose caller observed success remains present, and every revocation whose caller observed success remains absent, through concurrent writers, ordinary I/O failure, and crash recovery. |
| P3 | `NoStuck`; `CrashedHolderEventuallyCleared` | A later call never faces a crashed holder that the recovery protocol can permanently mistake for the live owner, and fair recovery eventually removes every recoverable crashed marker encountered by a waiter. |

Every configuration checks `NoStuck`, including configurations whose expected
failure is P1 or P2, and checks the temporal recovery property. Each negative
configuration disables exactly one protection from the passing protocol.

## Preconditions

- SHA-384 is treated as collision resistant: a hash identifies the executable
  bytes that produced it.
- “Approved by the user” means the approval authority selected those bytes.
  The model does not formalize prompt authenticity or the unsettled pin-set
  seal. An untrusted same-user process that can rewrite both the manifest and
  its trust anchor is outside this protocol, as the layer-split threat statement
  already records (`docs/specs/003-layer-split.md:123-152`).
- P1 applies only when vaultkeeper reports manifest-based executable trust.
  Explicit development bypasses are not modeled as trusted decisions.
- P2 begins when the public operation returns success or the CLI exits zero.
  A write or rename that reports an error need not take effect. Atomic rename
  prevents a torn visible manifest; durability is a separate obligation.
- P3 assumes later calls continue, the config directory remains accessible,
  and filesystem operations eventually return. Deliberate lock-path corruption
  and denial of service by another user are outside the model.
- All cooperating processes run this HEAD. Older releases that write without
  the shared lock are not HEAD writers and are not modeled.

## Runtime coverage at HEAD

| Runtime | Explicit approval | First-use writer | Read-only trust check | Executes the checked bytes | Trust revocation |
|---|---|---|---|---|---|
| Native | `approve` hashes, then calls `approve_manifest_hash` | Core `setup` stages and later commits TOFU | Core trust verification | No. Native `run` explicitly supplies no executable identity before spawning. | None |
| TypeScript | CLI `approve` calls `approveExecutable` | `setup` commits TOFU after mint succeeds | `checkExecutableTrust` | No. CLI `exec` checks `--caller`, then later spawns the distinct command after `--`. | None |
| WASM Node host | None | WASM `setup` uses the Rust core and host lock | Through core setup | No execution path in the WASM SDK | None |

Accordingly, `ExplicitApprovalWriters` is `{Native, TypeScript}` and
`FirstUseWriters` is `{Native, TypeScript, Wasm}` in every configuration. The
model does not invent a WASM explicit-approval path.

The existing TypeScript CLI command named `verify` is not a trust-manifest
check: it verifies a detached signature against a supplied public key and stdin
payload (`packages/cli/src/commands/verify.ts:53-61` and
`packages/cli/src/commands/verify.ts:140-160`). It neither hashes an executable
nor reads the manifest, so it is excluded. The manifest-aware `trust status`
verification command is designed but not implemented at this HEAD
(`docs/specs/001-surface-governance.md:31`). The model's read-only verification
path is the implemented `checkExecutableTrust` used by TypeScript `exec` and the
core verification used by setup.

HEAD has no trust-revocation command or library method. The future surface is
only designed (`docs/specs/001-surface-governance.md:215`). `Revoker` is
therefore an unattributed specification actor: it makes the required
revocation half of P2 checkable without falsely assigning that path to a
runtime. `TrustManifest_merge_only_revoke.cfg` demonstrates why such a future
operation cannot be implemented by passing a reduced snapshot to the current
merge-only save helper.

## Current status

The existing shared writer lock provides the serialization protection modeled
by `SerializeWriters = TRUE` for cooperating HEAD writers. HEAD does not yet
provide the complete passing protocol:

- trust checking is separated from execution and does not bind an immutable
  executable object;
- manifest publication does not guarantee the directory entry is durable
  before success on every supported filesystem/host;
- crash recovery judges marker ownership by PID liveness, not process
  incarnation; and
- there is no trust-revocation operation, while the save helpers intentionally
  merge approvals and cannot remove a hash.

`TrustManifest_ok.cfg` is therefore the required hardened protocol, not a claim
that HEAD already passes all three properties.

## Run

TLC 2.16 and Java 11 or later are required. From this directory:

```sh
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -deadlock -workers 1 \
  -metadir "${TMPDIR:-/tmp}/tlc-tm-ok" \
  -config TrustManifest_ok.cfg TrustManifest.tla
```

Use a distinct metadata directory and replace the configuration filename for
another row. TLC metadata belongs outside the repository.

## Observed results

All rows were run on 2026-12-17 with TLC 2.16 and one worker. These are only the
results actually observed.

| Configuration | Single variation | Observed result |
|---|---|---|
| `TrustManifest_ok.cfg` | All five protections enabled | Pass: 8,453,017 generated states; 2,886,923 distinct states; depth 43 |
| `TrustManifest_no_run_binding.cfg` | `BindVerifiedBytes = FALSE` | Fail: `ExactBytesTrusted`; 1,635 generated states; 623 distinct states; depth 6 |
| `TrustManifest_no_writer_lock.cfg` | `SerializeWriters = FALSE` | Fail: `SuccessfulChangesRemain`; 105,104 generated states; 26,209 distinct states; depth 14 |
| `TrustManifest_no_durable_publish.cfg` | `DurablePublication = FALSE` | Fail: `SuccessfulChangesRemain`; 14,790 generated states; 4,563 distinct states; depth 9 |
| `TrustManifest_pid_only_owner.cfg` | `ExactOwnerIdentity = FALSE` | Fail: `NoStuck`; 1,891 generated states; 738 distinct states; depth 7 |
| `TrustManifest_merge_only_revoke.cfg` | `DedicatedRevocation = FALSE` | Fail: `SuccessfulChangesRemain`; 7,895 generated states; 2,605 distinct states; depth 8 |

## Counterexamples and smallest fixes

### Checked path is not the bytes that run

User-level interleaving:

1. The manifest contains the user-approved hash of executable A.
2. Trust verification hashes A and reports a manifest match.
3. Before execution, the path is replaced by unapproved executable B (or the
   caller supplies approved `--caller` A while asking the CLI to spawn B).
4. The later execution runs B under the trust decision made for A.

The TypeScript library hashes and loads the manifest at
`packages/vaultkeeper/src/vault.ts:1431-1437`. The CLI accepts that result at
`packages/cli/src/commands/exec.ts:93-103`, performs further asynchronous work,
then spawns `command[0]` at `packages/cli/src/commands/exec.ts:440-451`; its help
explicitly distinguishes the approved caller from the spawned command at
`packages/cli/src/commands/exec.ts:198-203`. Native `run` records that it has no
executable identity at `crates/vaultkeeper-cli/src/main.rs:711-723`, then spawns
`command[0]` at `crates/vaultkeeper-cli/src/main.rs:1001-1016`.

Smallest protocol fix: stop accepting a pathname or `--caller` assertion as
the execution identity. Resolve and open the executable, hash that immutable
file object, check the hash, and execute the same object (including an
equivalent bound-script path for interpreted files). Both launchers need the
same native execution-bound primitive; a second pathname read before spawn is
still a check-then-use race.

### Writer serialization removed

User-level interleaving:

1. Two mutations load the same manifest independently.
2. An approval prepares a replacement containing its new hash while a
   revocation prepares removal from the old snapshot.
3. The revocation publishes, then the stale approval publishes its complete
   replacement.
4. The revocation reports success although the revoked hash is present again.

The same stale-snapshot shape with two approvals loses whichever approval
publishes first. The present code already contains the smallest fix: every
mutation must use the same physical-directory writer lock and reload after
acquiring it. Rust does that at
`crates/vaultkeeper-core/src/identity/manifest.rs:78-97` and
`crates/vaultkeeper-core/src/identity/manifest.rs:121-143`; TypeScript does it
at `packages/vaultkeeper/src/identity/manifest.ts:108-151`. The native and Node
hosts share the populated-directory acquisition protocol at
`crates/vaultkeeper-cli/src/host/trust_lock.rs:47-98` and
`packages/vaultkeeper-wasm/host/trust-lock.js:59-115`.

Smallest fix for any new writer, especially revocation: use that existing lock
and locked reload. Never publish a snapshot obtained before lock acquisition.

### Rename reported before crash durability

User-level interleaving:

1. A revocation writes a temporary manifest and atomically renames it over the
   old one.
2. Lock release and the public operation report success.
3. A storage or power crash occurs before the renamed directory entry is
   durable.
4. Recovery exposes the old manifest, including the revoked hash.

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

### Merge-only save used as revocation

User-level interleaving:

1. The manifest contains approved hash A.
2. A future revoke caller constructs a snapshot with A omitted and passes it to
   the existing save helper.
3. The helper merges only incoming approvals into the current manifest, so the
   omitted A remains.
4. The save returns success; if the caller reports revocation success, P2 is
   already false without concurrency or crash.

Rust documents and implements approval-only merge at
`crates/vaultkeeper-core/src/identity/manifest.rs:72-98`. TypeScript does the
same at `packages/vaultkeeper/src/identity/manifest.ts:154-176`. Neither has a
trust-revoke entry point at this HEAD.

Smallest fix: add a dedicated lock-scoped revocation mutation that reloads the
current manifest, removes exactly the authorized namespace/hash, publishes the
result durably, and reports success only afterward. Keep the existing helper
approval-only (and name/document it that way); changing it back to replacement
save would reintroduce lost updates for stale approval snapshots.

## Action-to-code mapping

| Model action | HEAD behavior |
|---|---|
| `BeginExplicitApproval`, `HashExplicitApproval` | Native CLI hashes before approval at `crates/vaultkeeper-cli/src/main.rs:1236-1259`; TypeScript CLI enters `approveExecutable` at `packages/cli/src/commands/approve.ts:76-86`, which hashes at `packages/vaultkeeper/src/vault.ts:1401-1406` |
| `HashFirstUseApproval`, `ConsultUnlockedManifest` | Rust hashes then loads at `crates/vaultkeeper-core/src/identity/trust.rs:142-150`; TypeScript does so at `packages/vaultkeeper/src/identity/trust.ts:88-97` |
| `CompleteGatedOperation` | Trust persistence is deferred until the gated operation succeeds at `crates/vaultkeeper-core/src/identity/trust.rs:18-27` and `packages/vaultkeeper/src/vault.ts:716-762` |
| `AcquireWriterLock`, `PrepareMutation` | Rust locked reload/conflict/merge at `crates/vaultkeeper-core/src/identity/trust.rs:81-105`; TypeScript at `packages/vaultkeeper/src/identity/trust.ts:184-201` |
| `WriteTemporary`, `Publish` | Rust temp write/rename at `crates/vaultkeeper-core/src/identity/manifest.rs:146-181`; TypeScript at `packages/vaultkeeper/src/identity/manifest.ts:179-206` |
| `ReleaseAfterPublish`, `ReportSuccess` | Rust guard lifetime is coupled to `LockedManifest` at `crates/vaultkeeper-core/src/identity/manifest.rs:113-143`; TypeScript releases in `finally` before returning at `packages/vaultkeeper/src/identity/manifest.ts:126-151` |
| WASM first-use writer | WASM `setup` reaches core at `crates/vaultkeeper-wasm/src/wasm_impl.rs:1894-1947`; the bridge requires and retains the host release callback at `crates/vaultkeeper-wasm/src/wasm_impl.rs:721-748` |
| `CrashLockHolder`, `RecoverCrashedLock` | Native recovery at `crates/vaultkeeper-cli/src/host/trust_lock.rs:115-163`; Node recovery at `packages/vaultkeeper-wasm/host/trust-lock.js:16-56` |
| `HashForTrust`, `CheckManifest` | Rust trust verification at `crates/vaultkeeper-core/src/identity/trust.rs:142-183`; TypeScript read-only check at `packages/vaultkeeper/src/vault.ts:1431-1456` |
| `ReplaceExecutableAfterCheck`, `RunTrustedExecutable` | The asynchronous gap and distinct spawn target are visible at `packages/cli/src/commands/exec.ts:359-451`; native `run` has no checked identity at `crates/vaultkeeper-cli/src/main.rs:711-733` |

## Model switches

| Constant | Meaning |
|---|---|
| `BindVerifiedBytes` | Execute the immutable file object whose bytes were hashed, rather than resolving a path or asserted caller again later. |
| `SerializeWriters` | Every mutation acquires the shared physical-directory lock and reloads before preparing a replacement. |
| `DurablePublication` | A completed publication survives the modeled storage crash before success can be reported. |
| `ExactOwnerIdentity` | Recovery can distinguish the crashed owner process from a later process that reused its PID. |
| `DedicatedRevocation` | Revocation is an explicit removing mutation, not an attempted omission passed through approval-only merge. |

## Limits

- The manifest is one set of hashes. Multiple namespaces, hash order, trust
  tiers, JSON validation, and duplicate suppression do not affect the checked
  interleavings and are abstracted away.
- Each native, TypeScript, and WASM actor performs at most one approval. The
  abstract revoker performs at most one revocation, and the model permits one
  storage crash and one trusted execution. TLC exhaustively explores that
  finite abstraction, not an unbounded deployment.
- The model represents first-use conflict reclassification as a fresh locked
  load and delta preparation. It does not model Sigstore because the HEAD
  implementations always fall through for arbitrary executables.
- Atomic rename is assumed for the built-in native and Node hosts. A custom
  WASM host that violates the host contract is outside the model.
- Executable binding covers the primary file's exact bytes. Interpreter,
  dynamic-library, plugin, and environment identity require separate policy.
- A storage crash rolls the manifest back to the last durable publication. The
  model does not predict which filesystems lose a particular rename; it checks
  the protocol consequence when durability was not established.
- Lock candidate cleanup, retry sleep, the ten-second deadline, permissions,
  and symlink-retarget protection are omitted. They do not distinguish a
  crashed process from an unrelated live process with the same PID. All
  manifest I/O is assumed to stay in the physical directory returned by the
  acquired lock, matching HEAD.
