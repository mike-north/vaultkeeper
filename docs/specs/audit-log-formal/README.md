# Formal model of release audit logs

`AuditLog.tla` models the acknowledgement boundary for secret release, the
native `keeper-audit.jsonl` writer, concurrent appenders, ordinary I/O errors,
process and storage crashes, and legitimate audit-file rotation or replacement.
All code references on this page are pinned to commit
`267c9ede1e06a02eb786800e199de08a4dfa0b07`.

The required property is:

> Whenever secret material leaves the keeper or an executable release path, a
> complete record of that release already exists and remains reachable through
> the configured audit root. If the record cannot be acknowledged, the material
> is not released.

“Remains reachable” is stronger than “was once appended.” It includes a later
legitimate rotation or replacement of the append target. It does not promise
survival against an unsandboxed same-user process deliberately rewriting or
deleting the log and its trust material. The layer-split threat statement says
that such a process can rewrite user-owned files and that deletion and rollback
are not prevented (`docs/specs/003-layer-split.md:123-152`). The model's
`RotateAuditPath` is therefore a cooperating operational action, not an attacker
action.

## Governing promises and delivery scope

The layer-split design defines an audit record and requires every decision and
release to be recorded before custody access or material handoff (KP4 at
`docs/specs/003-layer-split.md:201-229`). It also says every eventual deployment
shape is intended to use the same keeper flow
(`docs/specs/003-layer-split.md:252-279`). That is target architecture, not a
claim that every pinned runtime already uses it.

The delivered, narrower contract is explicit:

- the Rust keeper records an outcome before releasing material, and an
  unacknowledged record prevents release
  (`docs/specs/001-surface-governance.md:268-277`);
- native profile and `--set` overlay reads use `keeper-audit.jsonl`, fail the
  launch when a record cannot be saved, and start the child only after all
  entries resolve (`docs/specs/001-surface-governance.md:239-261`); and
- a generic `Keeper<A>` can establish only that its caller-supplied
  `AuditSink::record` returned success. File completeness, durability and path
  reachability are properties of a concrete sink, not of the trait alone
  (`crates/vaultkeeper-keeper/src/audit.rs:93-99`).

Accordingly, two findings below are current-code gaps relative to the stronger
property requested here, but only native profile/overlay reachability is within
the currently delivered file-sink promise. Missing audit coverage in native
token launch, TypeScript, and WASM is a proposed expansion toward the layer-split
architecture, not mislabeled as a violation of the narrower shipped promise.

## Runtime coverage at the pinned revision

| Executable path | Actual release order | Audit writer at this revision | Model operation |
|---|---|---|---|
| Native `run --profile` and profile-backed `--set` | `resolve_profile` completes before launch (`crates/vaultkeeper-cli/src/main.rs:713-735`); each keeper read acknowledges a released record before returning bytes (`crates/vaultkeeper-keeper/src/flow.rs:259-290`) | `ProfileAudit` at the configuration directory (`crates/vaultkeeper-cli/src/main.rs:738-748`) | `Profile` / `ProfileA` / `ProfileB` in `CurrentAuditedOps` |
| Native `run --token`; deprecated native `exec` delegates to it | authorize, reserve, `read_secret`, build environment, launch (`crates/vaultkeeper-cli/src/main.rs:831-900` and `crates/vaultkeeper-cli/src/main.rs:959`); the alias delegates at `crates/vaultkeeper-cli/src/main.rs:464-485` | None for the primary token secret. A nonempty `--set` overlay separately uses `ProfileAudit` (`crates/vaultkeeper-cli/src/main.rs:902-956`) | `NativeToken` |
| TypeScript `run --token` | authorize, read accessor, launch (`packages/cli/src/commands/run.ts:161-175`) | None | `TypeScriptRun` |
| TypeScript `exec --secret` | authorize, read accessor, spawn child (`packages/cli/src/commands/exec.ts:397-451`) | None | `TypeScriptExec` |
| WASM secret export | `authorize` eagerly consumes the core handle into `WasmAuthorization` (`crates/vaultkeeper-wasm/src/wasm_impl.rs:1970-2006`), and `readSecret` moves it to JavaScript (`crates/vaultkeeper-wasm/src/wasm_impl.rs:2193-2217`) | None. No native file-writer path is assigned to browser WASM. | `WasmExport` |
| Direct Rust `Keeper<A>` use | decision record, custody retrieval, released record, return (`crates/vaultkeeper-keeper/src/flow.rs:235-305`) | Embedder-supplied `A`; the concrete file claims apply only when `A` supplies them | Same audited protocol, conditional on the sink preconditions |

A targeted search of product implementations at the pinned revision finds one
production `AuditSink` implementation: native `ProfileAudit`. There is no
TypeScript or WASM audit writer to model. `WasmExport` models an executable
release that the WASM runtime really performs; it does not invent a filesystem
writer that runtime lacks.

## Model boundary and preconditions

- An operation begins after the authorization decision is accepted and, for a
  keeper read, after custody has returned material to the keeper, but before
  the terminal released record is written or material leaves the keeper. The
  earlier decision record is outside the state space; its successful
  acknowledgement is a precondition.
- The initial audit target is an empty, owner-only regular file at the
  configured path. Creation publication, ownership, mode, hard-link, symlink,
  reparse-point, and extended-ACL checks are implemented by the concrete sink
  but abstracted as this entry precondition
  (`crates/vaultkeeper-cli/src/profile_audit.rs:174-219` and
  `crates/vaultkeeper-cli/src/profile_audit/windows.rs:116-197`).
- All cooperating appenders use the modeled protocol. An unrelated program
  ignoring the advisory lock is not a Vaultkeeper concurrent writer. The model
  does not treat a malicious same-user rewrite as a product bug.
- Encoding succeeds only with all schema fields present. `encode` constructs
  the allowlisted object and appends a newline before any file access
  (`crates/vaultkeeper-cli/src/profile_audit.rs:49-103`). The model represents
  those bytes as adjacent begin/body/end tokens and derives completeness from
  their sequence; no action writes a pass/fail variable.
- `write_all` is not assumed atomic. Its fragments are separate actions. An
  advisory lock is what prevents cooperating writers from interleaving them.
- When `DurableAppend` is true, the storage system honors successful file and
  directory synchronization. The current sink calls `write_all`, `sync_all`,
  and the Unix publication sync in that order
  (`crates/vaultkeeper-cli/src/profile_audit.rs:115-143` and
  `crates/vaultkeeper-cli/src/profile_audit.rs:146-171`). Windows opens with
  write-through and later takes the same `sync_all` path
  (`crates/vaultkeeper-cli/src/profile_audit/windows.rs:149-164`). The model
  does not turn those calls into proof of every platform's storage contract;
  the negative configuration makes the required effect explicit.
- A process crash releases its operating-system advisory lock. At most one
  storage crash and the finite set of configured rotations occur. Each bounded
  operation may otherwise interleave freely at every modeled phase.
- `StableAuditPath` gives the configured root directory/index semantics that
  retain prior segments. It is a proposed protocol, not the meaning of the
  current single pathname.
- `NoStuck` is a state invariant about lock ownership: a waiter sees an empty
  lock or a live operation still in a lock-holding phase. It is not a scheduler
  fairness or eventual-completion claim.

## Actions and properties

The model follows the concrete sink's order rather than assuming an atomic
append API: encode; open the configured path; acquire the opened inode's
advisory lock; inspect the tail; append fragments; sync the file; sync the
publication; return acknowledgement and release the lock; then let the keeper
release material. Ordinary errors and process crashes may occur at every audit
phase. A storage crash restores only modeled durable state. Rotation may occur
between any two steps, including after `open` and after material release.

| TLA+ invariant | Meaning |
|---|---|
| `ReleasedRecordsComplete` | Every released operation has one adjacent begin/body/end record on some modeled inode. Partial or interleaved JSON is not a record. |
| `ReleasedRecordsReachable` | Every released operation has a complete record on an inode still reachable through the configured audit root. |
| `NoStuck` | Every append waiter can acquire now or is waiting on a live lock-holding operation. |

Every configuration includes `NoStuck`. Each negative configuration disables
exactly one protection. TLC stops at the first invariant violation, so a
negative row establishes only that violation and counterexample prefix. The
coverage companion omits both record invariants, which necessarily fail for a
direct release, and completes `TypeOK` plus `NoStuck`. The stable-path companion
omits only reachability, allowing TLC to establish that the detached inode still
contains a complete record and that `NoStuck` holds.

## Current protections and proposed protections

| Switch | Pinned implementation or proposal |
|---|---|
| `CoverAllReleases` | **Proposed.** False matches current runtime routing: only native profile/overlay and explicit keeper uses reach an audit sink. |
| `FailClosed` | **Current keeper behavior.** `acknowledge` maps any sink error to `ReadFailure::Audit`; terminal release occurs only after the released record is acknowledged (`crates/vaultkeeper-keeper/src/flow.rs:277-305`). `ProfileAudit::record` returns append failures (`crates/vaultkeeper-cli/src/profile_audit.rs:30-46`). |
| `SerializeAppends` | **Current concrete-sink behavior for cooperating writers.** The opened file is locked before tail inspection and stays locked through append and sync (`crates/vaultkeeper-cli/src/profile_audit.rs:106-143`). |
| `DurableAppend` | **Required effect of current synchronization calls.** The code attempts it with file and publication sync; the passing model assumes the platform actually supplies that effect. A platform without it must not acknowledge. |
| `StableAuditPath` | **Proposed.** The current sink validates and writes an opened handle but never binds the acknowledgement to continued reachability from the configured pathname. |

`AuditLog_ok.cfg` is therefore a proposed complete protocol, not a claim that
all pinned release paths already satisfy the property.

## Running TLC

TLC 2.16 and Java 11 or later are required. From this directory, use a distinct
metadata directory for each configuration:

```sh
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -deadlock -workers 1 \
  -metadir "$TMPDIR/tlc-audit-ok" \
  -config AuditLog_ok.cfg AuditLog.tla
```

## Observed results

All rows were run on 2026-12-17 with TLC 2.16 and one worker. These are only the
results actually observed.

| Configuration | One disabled protection or companion scope | Observed result |
|---|---|---|
| `AuditLog_ok.cfg` | All five protections enabled | Pass: 9,137 generated states; 2,658 distinct states; depth 27 |
| `AuditLog_no_coverage.cfg` | `CoverAllReleases = FALSE` | First violation: `ReleasedRecordsComplete`; 39 generated states; 34 distinct states; depth 3 |
| `AuditLog_no_coverage_companion.cfg` | Same switch; omits both necessarily failing record invariants | Pass: 122,225 generated states; 18,480 distinct states; depth 23 |
| `AuditLog_no_fail_closed.cfg` | `FailClosed = FALSE` | First violation: `ReleasedRecordsComplete`; 14 generated states; 11 distinct states; depth 4 |
| `AuditLog_no_serialization.cfg` | `SerializeAppends = FALSE` | First violation: `ReleasedRecordsComplete`; 3,514 generated states; 1,411 distinct states; depth 19 |
| `AuditLog_no_durable_append.cfg` | `DurableAppend = FALSE` | First violation: `ReleasedRecordsComplete`; 58 generated states; 28 distinct states; depth 14 |
| `AuditLog_no_stable_path.cfg` | `StableAuditPath = FALSE` | First violation: `ReleasedRecordsReachable`; 191 generated states; 86 distinct states; depth 14 |
| `AuditLog_no_stable_path_companion.cfg` | Same switch; omits only reachability | Pass: 201 generated states; 90 distinct states; depth 15 |

## Counterexamples and smallest fixes

### A release path bypasses the audit gate

Status: current code relative to the stronger target; proposed scope expansion
outside the narrower native profile/overlay file promise.

User-level interleaving:

1. A user invokes native `run --token`, TypeScript `run --token`, TypeScript
   `exec`, or a WASM secret export.
2. The runtime authorizes and reads the secret directly from its capability
   accessor.
3. It gives the secret to an environment, command, WASM wrapper, or JavaScript
   caller without calling any audit writer.
4. The release exists, but neither a complete record nor a configured audit
   path exists for it. TLC reports `ReleasedRecordsComplete` first; reachability
   necessarily fails too.

The exact native, TypeScript and WASM orders are pinned in the runtime table
above. The smallest architecture-consistent fix is to route each secret
accessor through a keeper release API that creates the complete terminal event
and awaits a concrete sink before yielding plaintext. Native token redemption
can reuse `ProfileAudit`. A Node-hosted TypeScript or WASM path needs an
equivalent durable sink; browser WASM must require an embedder-provided sink or
decline the audited-release capability. Merely appending after `spawn` or after
returning a JavaScript string is too late.

### An audit error is ignored

Status: counterfactual regression check; current keeper behavior has the
protection.

User-level interleaving:

1. The keeper encodes a terminal release event.
2. Opening, checking, writing, or syncing the audit target returns an I/O error.
3. With `FailClosed` disabled, the error becomes release readiness.
4. The keeper releases material with no complete record.

Current code already applies the smallest fix: propagate every sink error
through `ReadFailure::Audit` and return without the value
(`crates/vaultkeeper-keeper/src/flow.rs:179-191` and
`crates/vaultkeeper-keeper/src/flow.rs:300-305`). Any future sink or release
path must preserve that same acknowledgement gate.

### Concurrent append fragments interleave

Status: counterfactual regression check; current `ProfileAudit` has the
protection for cooperating writers.

User-level interleaving:

1. Writers A and B open the same file and both observe a complete empty tail.
2. A writes its begin and body fragments.
3. B writes its begin fragment before A writes its end fragment.
4. A syncs, acknowledges and releases material, although A's three tokens are
   no longer adjacent and therefore do not form a complete JSON record.

The current sink's lock orders tail inspection, `write_all`, and sync at
`crates/vaultkeeper-cli/src/profile_audit.rs:115-143`. The smallest fix for any
new cooperating writer is to take that same per-file lock for the entire
tail-check/append/sync interval. Do not substitute assumptions about regular
file append atomicity.

### Acknowledgement is not crash durable

Status: required-effect check. Current code issues synchronization calls; the
model does not claim platform semantics beyond their observed success.

User-level interleaving:

1. The writer appends a complete line.
2. File and publication synchronization return, but with `DurableAppend`
   disabled those returns establish no durable state.
3. The sink acknowledges and the keeper releases material.
4. A storage crash restores the prior empty file, so the released operation has
   no complete or reachable record.

The current call order is `write_all`, `sync_all`, then Unix publication sync at
`crates/vaultkeeper-cli/src/profile_audit.rs:127-143`. The smallest protocol fix
where a host cannot honor those semantics is to make durable append an explicit
host capability and return an audit error rather than acknowledge. A durable
implementation must flush the complete record and its first-publication or
rotation metadata before returning success.

### Rotation detaches an acknowledged record

Status: current concrete-sink gap relative to the stronger reachability target.
It is a legitimate rotation race, not a same-user attacker finding.

User-level interleaving:

1. A profile read opens and validates inode A through
   `keeper-audit.jsonl` (`crates/vaultkeeper-cli/src/profile_audit.rs:177-219`).
2. It locks A, appends the complete released record, syncs it, returns
   acknowledgement, and the keeper hands bytes to the resolver
   (`crates/vaultkeeper-cli/src/profile_audit.rs:115-143` and
   `crates/vaultkeeper-keeper/src/flow.rs:277-290`).
3. A legitimate rotator replaces the configured pathname with empty inode B.
4. The complete record remains on inode A, but a reader following the configured
   audit path reaches only B. TLC therefore reports
   `ReleasedRecordsReachable`, while the companion completes
   `ReleasedRecordsComplete`.

The same failure can occur when replacement happens after `open` but before the
append: the writer continues using its validated handle and never revalidates
the pathname before acknowledgement. A post-write identity check alone would
still lose the record to a later rotation, so it cannot satisfy “stays
reachable.”

The smallest fix that meets the stated property is to make the configured audit
path a stable root containing immutable segments plus a durably published index
or manifest. Writers and the legitimate rotator share one namespace protocol;
rotation selects a fresh append segment while retaining every prior segment in
the root's reachability graph. The sink acknowledges only after both the record
and the index entry that reaches its segment are durable. Arbitrary same-user
deletion remains outside the property, as required by the threat model.
