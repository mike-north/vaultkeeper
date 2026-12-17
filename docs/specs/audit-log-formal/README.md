# Formal model of release audit logs

`AuditLog.tla` models the acknowledgement boundary for secret release, the
native `keeper-audit.jsonl` writer, concurrent appenders, ordinary I/O errors,
and process and storage crashes. Code references on this page are pinned to
commit `267c9ede1e06a02eb786800e199de08a4dfa0b07`, except for the current
sink described under incomplete-tail behavior.

At that revision, Vaultkeeper has no audit-log rotator, rotation command, or
promise to provide one. Replacing or rewriting the file from outside
Vaultkeeper is the same-user file rewrite already excluded by the layer-split
threat boundary (`docs/specs/003-layer-split.md:123-152`), so it is not an
action in this model.

The property evaluated here is:

> Whenever secret material leaves the keeper or another release surface, a
> complete, synchronized audit record of that release already exists. If the
> record cannot be acknowledged, the material is not released.

Any future rotation feature must preserve reachability of every acknowledged
record.

## Governing intent and delivered scope

The layer-split design defines the target architecture: every decision is
recorded before custody access and every release before material leaves the
keeper (KP4 at `docs/specs/003-layer-split.md:201-229`), and every deployment
shape is intended to use the same keeper flow
(`docs/specs/003-layer-split.md:252-279`). The frozen implementation has a
narrower delivered surface:

- `Keeper<A>` records an outcome before returning material, and a failed
  `AuditSink::record` prevents that return
  (`crates/vaultkeeper-keeper/src/flow.rs:277-305`);
- native profile and `--set` overlay reads use `ProfileAudit`, fail when a
  record cannot be saved, and start the child only after all entries resolve
  (`docs/specs/001-surface-governance.md:245-260`); and
- the generic `AuditSink` contract establishes only that the caller-supplied
  sink returned success (`crates/vaultkeeper-keeper/src/audit.rs:93-99`). File
  completeness and synchronization are conditional on using a sink with the
  concrete preconditions modeled here.

The uncovered paths below are implementation gaps relative to the property
being evaluated and proposed keeper architecture. They are not described as
violations of a narrower shipped promise that those paths already use
`keeper-audit.jsonl`.

## Release-surface coverage at the pinned revision

The operation names are model values, not invented runtime components. Where
one value represents several calls, the mapping is explicit below.

| Release surface | Verified release path | Audit at this revision | Model operation |
|---|---|---|---|
| `Keeper::read` and `Keeper::read_profile_secret` | `read_governed` acknowledges the released outcome before returning `outcome.value` (`crates/vaultkeeper-keeper/src/flow.rs:179-232` and `crates/vaultkeeper-keeper/src/flow.rs:235-305`) | Caller-supplied `AuditSink`; native profile callers supply `ProfileAudit` | `KeeperRead`, conditional on a sink satisfying the modeled file preconditions |
| Native `run --profile`, `run --profile-file`, and profile or token `--set` entries | `resolve_profile` uses `Keeper::read_profile_secret`; the command launches only after resolution (`crates/vaultkeeper-cli/src/main.rs:713-748` and `crates/vaultkeeper-cli/src/main.rs:922-959`) | `ProfileAudit` at the configuration directory | `NativeProfile`; `NativeProfileOne` and `NativeProfileTwo` are two concurrent attempts of this same surface |
| Native `run --token`; deprecated native `exec` | Authorize, reserve, `VaultKeeper::read_secret`, place the value in the environment, then launch (`crates/vaultkeeper-cli/src/main.rs:831-900` and `crates/vaultkeeper-cli/src/main.rs:959`); `exec` delegates to that path (`crates/vaultkeeper-cli/src/main.rs:464-485`) | None for the primary token secret; any `--set` entries separately use `NativeProfile` | `NativeToken` |
| TypeScript library `VaultKeeper.fetch` | `#resolveSecrets` yields plaintext and `delegatedFetch` injects it before dispatch (`packages/vaultkeeper/src/vault.ts:906-915`; `packages/vaultkeeper/src/access/delegated-fetch.ts:349-408`) | None | `TypeScriptLibrary` |
| TypeScript library `VaultKeeper.exec` | `#resolveSecrets` yields plaintext and `delegatedExec` injects it before `spawn` (`packages/vaultkeeper/src/vault.ts:954-963`; `packages/vaultkeeper/src/access/delegated-exec.ts:36-104`) | None | `TypeScriptLibrary` |
| TypeScript library `VaultKeeper.getSecret` | `createSecretAccessor` obtains the string and passes a buffer to the caller's callback (`packages/vaultkeeper/src/vault.ts:980-1021`; `packages/vaultkeeper/src/access/controlled-direct.ts:55-92`) | None | `TypeScriptLibrary` |
| TypeScript CLI `run --token` | Authorize, call `getSecret`, read the accessor, then launch (`packages/cli/src/commands/run.ts:161-174`) | None | `TypeScriptCli` |
| TypeScript CLI `exec --secret` | Authorize, call `getSecret`, read the accessor, then spawn; the cache retry uses the same path (`packages/cli/src/commands/exec.ts:397-451`) | None | `TypeScriptCli` |
| WASM `authorize` followed by `secret.read` | `authorize` eagerly calls core `read_secret` and stores the value in `WasmAuthorization` (`crates/vaultkeeper-wasm/src/wasm_impl.rs:1970-2006`); the package accessor calls `readSecret`, which returns a JavaScript string to its callback (`packages/vaultkeeper-wasm/src/index.ts:193-213` and `packages/vaultkeeper-wasm/src/index.ts:343-356`; `crates/vaultkeeper-wasm/src/wasm_impl.rs:2193-2217`) | None | `WasmReadSecret`, representing the combined eager-read and JavaScript-release path |
| WASM `VaultKeeper.retrieve` | Constructs `FileBackend`, calls `retrieve`, converts the result to text, and returns it; it does not authorize a token (`crates/vaultkeeper-wasm/src/wasm_impl.rs:2108-2117`; `packages/vaultkeeper-wasm/src/index.ts:402-410`) | None | `WasmRetrieve` |
| Rust core `VaultKeeper::read_secret` | Directly returns `handle_table.read_secret(handle)` (`crates/vaultkeeper-core/src/vault.rs:1251-1257`) | None | `RustCoreReadSecret` |

The three TypeScript access helpers are therefore fully accounted for:
`delegatedFetch` is the handoff inside library `fetch`, `delegatedExec` is the
handoff inside library `exec`, and `createSecretAccessor` is the handoff inside
library `getSecret`. They are implementation helpers, not additional package
root release methods. A search of production `AuditSink` implementations at
the pinned revision finds only native `ProfileAudit`.

## Model boundary and preconditions

- An operation begins after its authorization decision is accepted and, for a
  keeper read, after custody returns material to the keeper, but before the
  material reaches a resolver, caller, child, request, or JavaScript string.
  The earlier decision record is outside the state space; its successful
  acknowledgement is a precondition.
- The audit target is an empty, owner-only regular file at the configured
  pathname. Creation publication, ownership, mode, hard-link, symlink,
  reparse-point, and extended-ACL checks are implemented by the concrete sink
  but abstracted as entry preconditions
  (`crates/vaultkeeper-cli/src/profile_audit.rs:174-219` and
  `crates/vaultkeeper-cli/src/profile_audit/windows.rs:116-197`).
- All cooperating appenders use the modeled protocol. An unrelated same-user
  program that ignores the lock or edits the file is outside the property.
- `encode` constructs the allowlisted object and appends a newline before file
  access (`crates/vaultkeeper-cli/src/profile_audit.rs:49-103`). Adjacent
  begin/body/end tokens represent one complete line; no action writes a
  pass/fail variable.
- `write_all` is not assumed atomic. Separate token actions expose possible
  fragments, and the advisory lock prevents cooperating writers from
  interleaving them.
- With `DurableAppend = TRUE`, a successful file synchronization establishes
  the whole modeled byte sequence as crash durable. The concrete sink calls
  `write_all`, `sync_all`, and Unix publication sync in that order
  (`crates/vaultkeeper-cli/src/profile_audit.rs:115-171`); Windows opens with
  write-through and follows the same `sync_all` path
  (`crates/vaultkeeper-cli/src/profile_audit/windows.rs:149-164`). The model
  makes the required effect explicit without claiming more platform semantics
  than those calls provide.
- A process crash releases its operating-system advisory lock and leaves bytes
  already written to the file. A storage crash restores the last whole state
  established by modeled synchronization. A torn, unsynchronized tail that
  survives a storage crash is not modeled.
- `NoStuck` describes lock-state recoverability: a waiter sees no owner or a
  live operation in a lock-holding phase. It is not a fairness or eventual
  completion claim.

### Incomplete-tail behavior

The native sink locks the file and inspects its final byte. If the tail is
unterminated, it appends a newline before the next record, preserving the
fragment and keeping each acknowledged record on a line of its own
(`crates/vaultkeeper-cli/src/native_audit.rs`). Readers must skip incomplete
JSON lines. A torn tail alone therefore does not prevent later appends.

The model still represents the previous refusal behavior: a process crash
preserves partial `bytes` and `RejectIncompleteTail` fails later attempts.
It does not model the separator or establish recovery from a torn tail; the
concrete sink's regression test covers that behavior.

This is distinct from the storage-crash abstraction. `StorageCrash` restores
only `durableBytes`; it does not preserve an unsynchronized fragment as a torn
tail. The durability counterexample tests loss of an acknowledged record, not
storage tear behavior.

## Actions and properties

Except for incomplete-tail recovery described above, the modeled order follows
the concrete sink: encode; open the audit file; acquire its advisory lock;
inspect the tail; append fragments; synchronize;
acknowledge and release the lock; then release material. Ordinary errors and
process crashes may occur at every audit I/O phase. One storage crash may
restore only modeled durable bytes.

| TLA+ invariant | Meaning |
|---|---|
| `ReleasedRecordsComplete` | Every released operation has one adjacent begin/body/end record in the audit file. Partial or interleaved JSON is not a record. |
| `NoStuck` | Every append waiter can acquire now or is waiting on a live lock-holding operation. |

Every configuration includes `NoStuck`. Each negative configuration disables
exactly one protection. TLC stops at the first invariant violation, so a
negative result establishes only that counterexample prefix. The coverage
companion uses one audited and one direct operation and omits the necessarily
failing record invariant so `TypeOK` and `NoStuck` can complete.

## Current and proposed protections

| Switch | Pinned implementation or proposal |
|---|---|
| `CoverAllReleases` | **Proposed.** False matches current routing: native profile/overlay and explicit keeper reads reach an audit sink; the other table rows do not. |
| `FailClosed` | **Current keeper behavior.** Sink errors become `ReadFailure::Audit`, and terminal release occurs only after the released record is acknowledged (`crates/vaultkeeper-keeper/src/flow.rs:277-305`). `ProfileAudit::record` returns append failures (`crates/vaultkeeper-cli/src/profile_audit.rs:30-46`). |
| `SerializeAppends` | **Current concrete-sink behavior.** The file is locked before tail inspection and stays locked through append and synchronization (`crates/vaultkeeper-cli/src/profile_audit.rs:106-143`). |
| `DurableAppend` | **Required effect of current synchronization calls.** The passing model assumes successful synchronization supplies this effect. A host that cannot supply it must return an audit error rather than acknowledge. |

`AuditLog_ok.cfg` is a proposed complete release gate exercised with the real
native profile and token surfaces. It is not a claim that the pinned token path
already uses the sink.

## Running TLC

TLC 2.16 and Java 11 or later are required. From this directory, give each
configuration a distinct metadata directory:

```sh
java -cp "$TLA2TOOLS_JAR" tlc2.TLC -deadlock -workers 1 \
  -metadir "$TMPDIR/tlc-au3-<name>" -config <cfg> AuditLog.tla
```

## Observed results

All rows were run on 2026-12-17 with TLC 2.16, deadlock checking, and one
worker. The table contains only the results observed from the final files.

| Configuration | Disabled protection or companion scope | Observed result |
|---|---|---|
| `AuditLog_ok.cfg` | All four protections enabled | Pass: 1,429 generated states; 442 distinct states; depth 24 |
| `AuditLog_no_coverage.cfg` | `CoverAllReleases = FALSE`; all mapped release groups present | First violation: `ReleasedRecordsComplete`; 89 generated states; 75 distinct states; depth 3 |
| `AuditLog_no_coverage_companion.cfg` | Same switch; omits the necessarily failing record invariant | Pass: 301 generated states; 98 distinct states; depth 15 |
| `AuditLog_no_fail_closed.cfg` | `FailClosed = FALSE` | First violation: `ReleasedRecordsComplete`; 14 generated states; 8 distinct states; depth 4 |
| `AuditLog_no_serialization.cfg` | `SerializeAppends = FALSE` | First violation: `ReleasedRecordsComplete`; 2,154 generated states; 772 distinct states; depth 18 |
| `AuditLog_no_durable_append.cfg` | `DurableAppend = FALSE` | First violation: `ReleasedRecordsComplete`; 52 generated states; 23 distinct states; depth 13 |

## Counterexamples and smallest fixes

### A release surface bypasses the audit gate

Status: current implementation gap relative to the property evaluated here;
not a claim that the narrower shipped file-sink documentation promises these
paths are already covered.

With `CoverAllReleases = FALSE`, any uncovered operation moves directly from
ready to released without adding bytes. The full coverage configuration names
the current gaps: native token release; TypeScript library `fetch`, `exec`, and
`getSecret`; TypeScript CLI `run` and `exec`; the WASM eager/readSecret path;
WASM `retrieve`; and Rust core `read_secret`. TLC first chooses the native
token path, but every uncovered model value has the same two-step
counterexample.

The smallest architecture-consistent repair is to put the keeper release gate
at each point where plaintext first leaves its owning boundary:

- route native token redemption through `Keeper` with `ProfileAudit` before
  inserting the value into the child environment;
- route TypeScript library `fetch`, `exec`, and `getSecret` through an audited
  release operation before `delegatedFetch`, `delegatedExec`, or the accessor
  callback receives plaintext; the TypeScript CLI paths then use that same
  covered library boundary;
- make WASM `authorize` use the gate before its eager core read can populate
  `WasmAuthorization`, and make `retrieve` authorize and use that same gate
  rather than calling `FileBackend::retrieve` directly; a host without a
  suitable sink must decline the audited release capability; and
- make Rust core `read_secret` internal to the keeper path or require an audit
  acknowledgement before it returns material.

`Keeper::read` already has the acknowledgement gate. A concrete deployment
still must provide a sink whose durability behavior meets the modeled
preconditions. Recording after a child starts, a request dispatches, a callback
runs, or a JavaScript string is returned is too late.

### An audit error is ignored

Status: counterfactual regression check; current keeper behavior has the
protection.

An I/O error before acknowledgement moves to `audit-error`. With
`FailClosed = FALSE`, that state can release material without a complete
record. The current fix is already present: map every sink failure to
`ReadFailure::Audit` and return without the value
(`crates/vaultkeeper-keeper/src/flow.rs:300-305`). Every added release path must
preserve that gate.

### Concurrent append fragments interleave

Status: counterfactual regression check; current `ProfileAudit` has the
protection for cooperating writers.

Without serialization, two native profile attempts both accept the empty tail.
The second writes its begin token between the first attempt's body and end
tokens. The first then synchronizes, acknowledges, and releases even though its
three tokens are not adjacent. The existing fix is to hold the same file lock
across tail inspection, `write_all`, and synchronization. A new writer must use
that protocol rather than assume regular-file append atomicity.

### Acknowledgement is not crash durable

Status: required-effect check. The code issues synchronization calls; the
model does not claim platform behavior beyond the configured effect.

With `DurableAppend = FALSE`, an attempt appends a complete line,
synchronization establishes no durable bytes, the sink acknowledges, and the
keeper releases material. A later storage crash restores the prior empty file,
violating `ReleasedRecordsComplete`. A host unable to make the complete line
durable must return an audit error instead of acknowledgement.
