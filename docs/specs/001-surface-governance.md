# Specification: CLI & Library Surface Governance

Status: draft for review · Applies to: `vaultkeeper-cli`, `@vaultkeeper/cli`, `vaultkeeper` (TS lib),
`@vaultkeeper/wasm`, `vaultkeeper-core` · Authority: this document is the **design gate** for the programmatic
integration surfaces. Feature work conforms to it; a surface change that is not also a diff to this spec is a
review failure (§1.4, §2.5).

Grounded in code read from `origin/main` @ `87c615f`: `crates/vaultkeeper-cli/src/main.rs` (clap definitions,
authoritative for the CLI), `packages/vaultkeeper/api-report/vaultkeeper.api.md` and `src/index.ts` (library).
Three registers are kept distinct throughout: **IS** (current inventory), **SHOULD BE** (normative rule),
**BROKEN** (a divergence, §1.3).

---

## Part 1 — CLI Surface

### 1.0 Command purposes (normative one-liners)

Each command's purpose, stated as the canonical one-liner — these are also the first line of
each command's `--help` and are pinned by the help snapshots (§3.2). A purpose change is a
surface change.

| Command                                                                                                                             | Purpose                                                                                                                                                                                                                                                                                                        |
| ----------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `exec` _(deprecated → `run --token`; hidden from `--help`, still works until 1.0)_                                                  | Legacy alias for single-token launching; folds into `run` and retires at 1.0 (B9). Landed: emits a stderr-only deprecation notice, delegates entirely to `run --token`'s launch path.                                                                                                                          |
| `secret store`                                                                                                                      | Save a secret into the active backend (value read from stdin — never from arguments). _(was `store`, deprecated alias until 1.0)_                                                                                                                                                                              |
| `secret delete`                                                                                                                     | Remove a secret from the active backend. _(was `delete`)_                                                                                                                                                                                                                                                      |
| `migrate`                                                                                                                           | Upgrade the file store to the current format.                                                                                                                                                                                                                                                                  |
| `doctor`                                                                                                                            | Run preflight checks and report whether vaultkeeper is ready to use on this machine.                                                                                                                                                                                                                           |
| `trust approve`                                                                                                                     | Trust an executable: record its hash in the trust manifest. _(was `approve`; PATH positional)_                                                                                                                                                                                                                 |
| `trust dev-mode`                                                                                                                    | Enable or disable relaxed identity verification for a script during development. _(was `dev-mode`)_                                                                                                                                                                                                            |
| `trust status` _(designed)_                                                                                                         | Report the current trust state of an executable — recomputed hash vs manifest, tier, dev-mode status; scriptable exit code (0 intact / 2 mismatch-or-conflict).                                                                                                                                                |
| `key rotate`                                                                                                                        | Rotate the vault encryption key, re-sealing stored state under the new key. _(was `rotate-key`)_                                                                                                                                                                                                               |
| `key revoke`                                                                                                                        | Emergency-revoke the vault encryption key, invalidating all outstanding tokens. _(was `revoke-key`)_                                                                                                                                                                                                           |
| `config init`                                                                                                                       | Create a new configuration file with defaults.                                                                                                                                                                                                                                                                 |
| `config show`                                                                                                                       | Print the current effective configuration.                                                                                                                                                                                                                                                                     |
| `backend capabilities`                                                                                                              | Report the active backend's security capabilities (e.g. per-use presence enforcement).                                                                                                                                                                                                                         |
| `profile init`                                                                                                                      | Scaffold a new named environment profile.                                                                                                                                                                                                                                                                      |
| `profile show`                                                                                                                      | Display a profile's entries and their policy — never secret values.                                                                                                                                                                                                                                            |
| `profile list`                                                                                                                      | List the available profiles.                                                                                                                                                                                                                                                                                   |
| `profile lint`                                                                                                                      | Validate a profile and warn where its policy is looser than this machine's defaults (advisory).                                                                                                                                                                                                                |
| `lease issue`                                                                                                                       | Issue a signing lease for a profile entry, proving human presence at issuance. _(was `session mint`, deprecated alias until 1.0)_                                                                                                                                                                              |
| `lease revoke`                                                                                                                      | Revoke an outstanding lease by id, or every outstanding lease for a signing key. _(was `session revoke`)_                                                                                                                                                                                                      |
| `run` _(landed — native Rust CLI; `--token` source landed on the TS CLI too, `--profile`/`--profile-file` native-CLI-only for now)_ | Launch a command with one or more secrets available in its subshell — stdio- and signal-transparent. The source options (`--profile`, `--token`, `--set`) describe only _how many secrets and by what means they are populated_; the operation is one. (Owner-adjudicated: `run` is the single launcher verb.) |
| `lease redeem` _(designed; library/core operation — CLI shape deliberately TBD)_                                                    | Redeem a signing lease into an in-process signing handle for non-interactive signing. _(né `session redeem`)_                                                                                                                                                                                                  |

### 1.1 Command tree (normative inventory)

Landed on `origin/main`. `stdin`/`stdout`/`stderr` columns state the contract; `exit` is the success/typed
range. "Secrets" = does a secret value transit this command, and by what channel.

| Command                                                | Positional            | Flags                                                                                                                                                                                                                                                                                                                                         | stdin                                           | stdout                                                               | Secrets                                                                                      | exit                                |
| ------------------------------------------------------ | --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- | ----------------------------------- |
| `exec` _(deprecated — hidden alias for `run --token`)_ | `COMMAND…` (trailing) | `--token <jwe>`                                                                                                                                                                                                                                                                                                                               | inherited by child                              | child's                                                              | value → child env (`VAULTKEEPER_SECRET`)                                                     | child's code                        |
| `run`                                                  | `COMMAND…` (trailing) | `--profile <n>` \| `--profile-file <p>` \| `--token <jwe>` (exactly one, native CLI; TS CLI: `--token` only), `--as <VAR>` (`--token` only, default `VAULTKEEPER_SECRET`), `--set <VAR=SECRET>` (native CLI only), `--dry-run` (native CLI only), `--require-presence-at-issuance` (per §3.3.1 r.5; `--profile` source only, native CLI only) | inherited by child (never read by `run` itself) | child's (`--dry-run` prints the plan to stdout instead of launching) | value → child env; `--token` redeems an already-minted JWE, `--profile`/`--set` mint/resolve | child's code (128+N on signal-kill) |
| `store`                                                | —                     | `--name <n>`, `--raw`, `--require-presence-per-use`                                                                                                                                                                                                                                                                                           | **secret value**                                | status line                                                          | value ← stdin                                                                                | 0 / 1                               |
| `delete`                                               | —                     | `--name <n>`, `--require-presence-per-use`                                                                                                                                                                                                                                                                                                    | —                                               | status line                                                          | —                                                                                            | 0 / 1                               |
| `doctor`                                               | —                     | —                                                                                                                                                                                                                                                                                                                                             | —                                               | check report                                                         | —                                                                                            | 0 ready / 1 not                     |
| `approve`                                              | —                     | `--path <p>`                                                                                                                                                                                                                                                                                                                                  | —                                               | confirmation                                                         | —                                                                                            | 0 / 1                               |
| `dev-mode`                                             | —                     | `--path <p>`, `--enable`                                                                                                                                                                                                                                                                                                                      | —                                               | confirmation                                                         | —                                                                                            | 0 / 1                               |
| `rotate-key`                                           | —                     | —                                                                                                                                                                                                                                                                                                                                             | —                                               | confirmation                                                         | —                                                                                            | 0 / 1                               |
| `revoke-key`                                           | —                     | —                                                                                                                                                                                                                                                                                                                                             | —                                               | confirmation                                                         | —                                                                                            | 0 / 1                               |
| `config init`                                          | —                     | —                                                                                                                                                                                                                                                                                                                                             | —                                               | confirmation                                                         | —                                                                                            | 0 / 1                               |
| `config show`                                          | —                     | —                                                                                                                                                                                                                                                                                                                                             | —                                               | config text                                                          | —                                                                                            | 0 / 1                               |
| `backend capabilities`                                 | —                     | `--json`                                                                                                                                                                                                                                                                                                                                      | —                                               | text \| JSON array                                                   | —                                                                                            | 0 / 1                               |
| `profile init`                                         | `NAME`                | `--profile-file <p>`                                                                                                                                                                                                                                                                                                                          | —                                               | confirmation                                                         | —                                                                                            | 0 / 1                               |
| `profile show`                                         | `NAME?`               | `--profile-file <p>`                                                                                                                                                                                                                                                                                                                          | —                                               | shape+policy text                                                    | never prints values                                                                          | 0 / 1                               |
| `profile list`                                         | —                     | —                                                                                                                                                                                                                                                                                                                                             | —                                               | name list                                                            | —                                                                                            | 0 / 1                               |
| `profile lint`                                         | `NAME?`               | `--profile-file <p>`                                                                                                                                                                                                                                                                                                                          | —                                               | warnings                                                             | never prints values                                                                          | **always 0** (advisory)             |
| `session mint`                                         | `PROFILE`             | `--entry <e>`                                                                                                                                                                                                                                                                                                                                 | —                                               | **JWE lease → stdout**                                               | lease (capability, not secret)                                                               | 0 / 1                               |
| `session revoke`                                       | —                     | `--jti <j>` \| `--key <k>` (xor)                                                                                                                                                                                                                                                                                                              | —                                               | confirmation                                                         | —                                                                                            | 0 / 1                               |

`store` accepts UTF-8 text and rejects malformed input. By default it removes
one final LF or CRLF. Both modes reject an empty or whitespace-only value
before writing, consistent with secret token validation. For accepted input,
the default mode preserves all remaining characters and `--raw` preserves the
entire input, including a final line ending.

Native `run` does not yet verify the receiving executable, so it exits 1 for
raw or lease entries requiring elevated trust, including `--set` entries
inheriting an elevated default. Dry runs describe the plan without resolving.

For `run` and `exec`, `--help` and `-h` before the `--` separator show Vaultkeeper help.
After the separator, both flags pass unchanged to the child.

**Finite-use JWE admission (issue #381).** Native `run --token` and its `exec` alias share one
persistent budget per token ID and config directory. Each admission spends one use before
the CLI can read its secret, including when the child subsequently fails to launch. Concurrent native
invocations reserve uses atomically, and exhaustion is a typed operational failure. The launcher checks
the persisted key state and token expiry after acquiring the per-token usage lock. Native `rotate-key`
and `revoke-key` are ordered against the key-state check and durable usage commit. If the token's
encryption key was revoked before that check, the launcher refuses the token without spending a use.
TypeScript and WASM key changes cannot take the native admission lock, so the launcher re-reads the
key state after the durable commit: a key change from any runtime that lands during admission and
leaves the token's key ineligible refuses the token (`KeyRevoked`), and the use stays spent. A filesystem error on that re-read is retried once,
then fails closed the same way; absent key state also refuses the token.
A key still in rotation grace remains eligible for tokens that name it in their protected header.
Unlimited tokens and `--dry-run` do not use the ledger. An unlimited token's key is still checked
against one fresh read of the persisted key state, without the lock or ledger, so a key revoked (or
rotated out of grace) after the CLI loaded its keys is refused. Keep the ledger with the keys in a
trusted config tree.
The TypeScript CLI uses the SDK's process-local accounting. Each TypeScript invocation starts with
the full token budget, including when it shares key material with the native CLI.

**In review / designed, not landed** (env-epic-spec.md §4, lease lane #298–#300) — rows tracked here so the
grammar review covers them before they land:

| Command                    | Positional | Flags           | Notes                                                                                           |
| -------------------------- | ---------- | --------------- | ----------------------------------------------------------------------------------------------- |
| `lease redeem` (shape TBD) | —          | lease presenter | lease redemption over the #268 handle table; **designed — library/core first, CLI surface TBD** |

### 1.2 Design grammar (SHOULD BE)

**G1 — Noun-verb for resource families; bare verb for whole-vault process actions.** A command earns a
**noun namespace** (`<noun> <verb>`) when it manages a _category of addressable resources_ with more than one
operation: `config`, `backend`, `profile`, `lease` (né `session`, ruling §3.3.1), and (post-B2/B3/B4 adjudication)
`secret`, `key`, `trust`. A command is a **bare top-level verb** only when it is a single process action against the vault as
a whole with no sibling operations on a shared resource — after adjudication, exactly two qualify: `run`
(the launcher) and `doctor` (the whole-machine check).

**G2 — The primary subject is positional; modifiers are flags.** A command's required primary subject — the
resource it acts on — is a **positional argument**. Options, policy toggles, and alternate sources are
**flags**. `profile show NAME`, `lease issue PROFILE`, `trust approve PATH` (see B4). A secret value is
**never** a positional or a flag value (G6).

**G3 — Flags are a surface-wide vocabulary with defined levels.** A concept has exactly one flag spelling
across the whole surface **and** a defined applicability _level_, and the two are inseparable — a flag's name
carries a promise about where it applies. Three levels:

- **Near-universal flags** — apply to nearly every command and mean the same thing everywhere: `--format`
  (and its `--json` alias) for output-format selection (§G5).
- **Family flags** — apply across a related group of commands with one fixed spelling: `--profile` is **the**
  single way any command references a profile; `--profile-file` is the explicit-path override; the
  `--require-presence-*` family (see B5) carries presence policy wherever presence applies.
- **Command-local flags** — meaningful to a single command (e.g. `--entry` selecting within a profile).

A new flag **must** state its level. Promoting a command-local flag to a family or near-universal level (or
the reverse) is a **surface change** and therefore a spec change (§1.4), never an ad-hoc addition.

**G4 — stdout is data; stderr is diagnostics.** stdout carries _only_ the command's payload — a JWE
(`lease issue`), a structured value (`--format json`), a name list, or the child's own stream (`run`). Every
human-facing message — progress, warnings, the file-only degradation notice, errors — goes to **stderr**.
This is the #279 rule generalized to the whole surface, and it is what makes every data-producing command
pipeable. `--dry-run` and human-report commands print their report to stdout (there is no child to protect),
but a command that emits a machine artifact must never interleave diagnostics into it.

**G5 — Output has an output-formatter architecture: generation is separated from formatting.** A command
_generates_ a value; a separate _formatter_ renders it. This separation is the rule — no command hand-rolls
its own serialization. Format selection is layered:

- **Explicit `--format <human|toon|json>`** wins whenever present. `--json` is a defined alias for
  `--format json`; no command invents a second machine-output switch.
- **Absent an explicit choice**, the CLI detects agentic invocation — the environment variables catalogued by
  [is-agentic-tui](https://github.com/mike-north/is-agentic-tui#supported-tools) — and defaults to
  [toon](https://toonformat.dev/) for token efficiency; otherwise it renders human-readable text.

When a structured format (`toon` or `json`) is selected, stdout is a **single well-formed document** and
nothing else — the totality rule of §G4 stands: diagnostics never interleave into it. This is a shared
output-formatter across the surface; its implementation lands as its own work item.

**G6 — Secrets never appear in argv.** A CLI-surface invariant, not a per-command choice. A secret value
enters only via **stdin** (`secret store`) and leaves only via **stdout** (`lease issue` prints a lease, `run`
injects into a child's environment). No command accepts a **raw secret** as a positional or flag value; `--set
VAR=SECRET` on `run` is the one deliberate exception and is documented as such, marked UNREVIEWED in
`--dry-run`. (Backend implementations honor the same rule downstream, e.g. Keychain writes send
credential data over stdin.) Lease tokens are a distinct case: they _do_ travel as values — a `--token <JWE>` flag,
a printed lease on stdout. This is unavoidable and permitted, because a lease is a scoped, expiring
**capability**, not a raw secret; but it still warrants care — a lease authorizes use, so it must be handled
deliberately and never logged casually.

The macOS Keychain backend updates an existing credential in its owning keychain. A rejected
update leaves the prior value in place. If the owning keychain or item becomes unavailable after
lookup, the replacement fails without creating another item. Before creating, the backend must
confirm the item is absent from every keychain in the search list. An unavailable keychain makes
that check fail. Creating a new item uses one `security -i` input line, subject to the tool's byte
limit, and rejects IDs containing a line break or NUL. The native TypeScript update path supports
legacy IDs with line breaks and IDs that exceed the interactive creation limit.

**G7 — Exit-code taxonomy.** `0` success; `1` a typed operational failure (the `VaultError` surface, §2.1);
`2` reserved for clap usage errors; `run` **propagates the child's exit code**, and a signal-terminated
child yields `128+N`. Advisory commands that cannot "fail" (`profile lint`) exit `0` on any successfully
loaded input and signal concerns only through stderr warnings — this is deliberate and normative, not a bug.

**G8 — `lint` judges what you wrote; `status` reports what is** _(owner-adjudicated)_.
`lint` is **advisory static analysis of an authored artifact** (a profile file): opinions about a document,
never a verdict — and it always exits `0`, because its baseline (this machine's config defaults) is
machine-relative, so gating on it would crown one machine's defaults as project authority. `status` is a
**factual state report against an objective baseline** (a recomputed hash vs the committed manifest): it does
not opine, it reports what is — with **meaningful, gate-safe exit codes** (`0` intact, non-zero for a
mismatch or conflict), safe for scripts and CI to gate on. The prior art is `git status` and `systemctl
status`: a state report, not an advisory. The exit-code semantics _derive from the subject_ — machine-relative
baselines cannot gate; objective baselines must. `doctor` is the bundled whole-machine `status`. New commands
must pick the verb that matches their subject; the near-synonyms `check`, `validate`, `verify`, and `audit`
are **reserved pending a spec proposal** — propose them through this spec, not ad hoc.

**G9 — YAML-first for structured configuration artifacts** _(owner-adjudicated)_. The committable structured
artifacts — profiles and the config file — are **canonically YAML**: it carries comments (the policy intent a
profile encodes deserves inline explanation) and is more token-efficient for the agentic readers that consume
it. JSON is **accepted for compatibility** during the migration window, so an existing `.json` artifact keeps
working, but new artifacts and all examples are YAML. Profile storage is therefore `profiles/<name>.yaml`
canonical (`.json` still accepted); `config init` writes YAML. The JSON→YAML migration is a tracked work
item. (This governs the on-disk _artifact_ format; the _wire_ encoding of config/claim JSON remains camelCase,
§L5.)

### 1.3 Inconsistencies (BROKEN) — the review surface

Each row is a concrete divergence from §1.2 with a recommended disposition. **fix-now** = correct before the
1.0 surface freeze; **legacy** = keep, document, and gate behind the deprecation path; **leave** = conforms
on reflection, recorded to close the question.

| #   | Location                                                                    | Violates | Divergence                                                                                                                                                                                                                                     | Disposition                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| --- | --------------------------------------------------------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| B1  | `store --name`, `delete --name`                                             | G2       | The primary subject (the secret name) is a **flag**, while `profile`/`session` make the subject positional.                                                                                                                                    | **fix-now**: `store NAME` / `delete NAME` positional; keep `--name` as a hidden deprecated alias for one minor.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| B2  | `store`, `delete`, `rotate-key`, `revoke-key` as bare verbs                 | G1       | These act on addressable resource categories (secrets; keys) but are top-level verbs.                                                                                                                                                          | **ADJUDICATED (owner)**: promote — `secret store NAME`, `secret delete NAME` (future `secret list`); `key rotate`, `key revoke` (future `key show`, `key generations`). Hyphenated/bare forms become deprecated aliases, removed at 1.0.                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| B3  | `dev-mode` as a bare top-level verb with `--enable`                         | G1/G2    | Trust-manifest operation stranded outside any namespace.                                                                                                                                                                                       | **ADJUDICATED (owner)**: joins the `trust` namespace — `trust dev-mode PATH …` (exact enable/disable shape settled at implementation under G2/G3). Deprecated alias until 1.0.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| B4  | `approve --path` (and `dev-mode --path`)                                    | G1/G2    | The subject is a flag, and the verb names the act without its noun: approving is a _trust_ decision. `command`/`bin` rejected as the noun — "command" is already load-bearing (`run … -- COMMAND`) and "bin" misdescribes interpreted scripts. | **ADJUDICATED (owner)**: `trust approve PATH` (positional). The `trust` namespace matches the domain's own vocabulary (trust manifest, trust tiers) and gains designed future members: `trust status PATH` (recompute + compare now; `--json`; exit 0 intact / non-zero mismatch — a scriptable gate primitive and the first-class surface for TOFU-conflict reporting), `trust list`, `trust revoke PATH`. Deprecated aliases until 1.0.                                                                                                                                                                                                                                                           |
| B5  | `store`/`delete` `--require-presence-per-use` vs `run` `--require-presence` | G3       | Two spellings for the presence family.                                                                                                                                                                                                         | **fix-now**: pick one before `run` lands. Recommend `--require-presence-per-use` (precise; "presence" alone is ambiguous about scope) across all commands, or a shared `--require-presence[=per-use]`. Resolve **before** #279 merges so `run` ships correct.                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| B6  | `session mint PROFILE --entry E` vs `profile show NAME`                     | G2       | Reviewed in #328: `mint` takes the profile positionally (consistent) but the _entry_ — arguably a co-primary subject — is a flag.                                                                                                              | **leave** (documented): the profile is the addressed resource; the entry is a selector within it, legitimately a flag. Recorded so the #328 question is closed, not reopened.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| B7  | `backend capabilities` is the only `backend` verb                           | G1       | A noun namespace with a single verb is defensible only if more verbs are foreseen.                                                                                                                                                             | **leave**: `backend list`/`backend test` are natural future siblings; the namespace is intentional headroom, not premature.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| B8  | `config`/`backend`/`profile` support `--json` unevenly                      | G5       | `backend capabilities` has `--json`; `config show`, `profile show/list` do not.                                                                                                                                                                | **fix-now (additive)**: any command whose output a script would consume gets `--json`. Audit `config show`, `profile show`, `profile list`, `doctor`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| B9  | `exec` vs `run` as separate launchers                                       | G1       | Both launch a delegated command with secret(s) in its subshell; token-vs-profile is the _source_, not a different action — two verbs for one operation.                                                                                        | **LANDED (issue #333, owner-adjudicated)**: `run` is the single launcher. `run --token <JWE> [--as VAR]` absorbs `exec` (`--as` defaults to `VAULTKEEPER_SECRET`); `exec` is a hidden, deprecated alias (stderr-only notice, removed at 1.0) on the native Rust CLI. TS CLI: `run --token`/`--as` landed as new functionality with the same stdio/signal-transparency contract; the TS `exec --secret/--env/--caller` command (a distinct, TOFU-trust-gated mint-from-scratch flow that has no `--token` mode to alias from) is unchanged — see the issue #333 PR description for why that pre-existing divergence isn't folded here. One stdio-transparency contract lives in one command (`run`). |

### 1.4 Evolution policy (SHOULD BE)

- **E1 — Spec-diff-in-PR.** A PR that adds, removes, or changes a command/subcommand/flag/exit-code **must**
  edit §1.1 and, if it bends a rule, §1.3 in the same PR. A surface change without a spec diff is an
  automatic review block. This is what makes drift visible as a reviewable diff rather than an archaeological
  finding.
- **E2 — Deprecation path.** A removed or renamed flag/command survives one minor release as a hidden alias
  emitting a stderr deprecation notice (never on stdout — G4), then is removed at the next minor. Renames land
  the new spelling and the alias together.
- **E3 — Cross-implementation enforcement.** The native and TS CLIs are one surface;
  `crates/vaultkeeper-conformance` is the mechanical proof of it. Every new command lands with conformance cases so the two CLIs
  cannot diverge — the surface is enforced by test, not by discipline.

---

## Part 2 — Library Surface

Rust profile resolution requires caller-supplied verified executable identity
at least as strong as an entry's `minTrust` before retrieving an elevated-trust
raw secret or lease. `ResolveOptions::executable_identity` carries the identity
and achieved tier; the caller must authenticate the evidence and ensure it
applies to the receiving executable. Elevated identities carry a lowercase
SHA-384 hex digest (96 characters); Dev-tier leases retain the `dev` sentinel.
`resolve_profile` takes mutable `ResolveOptions` containing the open vault and
its host, plus a `vaultkeeper_keeper::Keeper<A>` with an audit sink. The
resolver has no backend handle. For both raw and sealed entries it calls
`Keeper::read_profile_secret`, which verifies the configured backend's read
capability when presence is required. After retrieval it withholds the value
if the operation did not supply fresh presence evidence. The keeper records
an allow before retrieval and a release before handing bytes to the resolver.
The vault checks the persisted keys after that handoff and before sealing a
secret-backed lease. The profile resolves to a complete environment or an error.

Native profile reads, overlay reads and sealed-token releases acknowledge records
by appending and syncing `keeper-audit.jsonl` in the vault configuration directory.
Each line carries a schema version, request digest, decision, reason and outcome,
with asset version and evidence when available. The file is owner-only. If the CLI cannot use it
safely or save a record, the launch fails. The child starts only after every
entry resolves. Under the append lock, an unterminated tail is preserved and
separated by a newline before the next record; readers MUST skip incomplete
JSON lines. Dry runs do not access the file.

Native `run --token` and its `exec` alias authenticate the JWE before checking
overlay collisions. The keeper records the decision, calls the native durable
admission ledger for a finite use, and requires an acknowledged release record.
The existing key checks inside admission retain their order. After the release
record is acknowledged, the keeper rechecks the authenticating key against
published state and checks expiry before handing the value to the launcher.
A failed final check withholds the value and voids that release. An `attemptId`
correlates the decision, release and any void for one presentation, even
when multiple processes present the same token. The last outcome record for an
`attemptId` is the one that counts: a void supersedes an earlier release, so a
reader MUST NOT count releases without grouping by `attemptId`. A release records handoff to
the launcher. The ledger keeps an admitted use spent if handoff or launch fails.
Unlimited-use tokens have no ledger entry and still require audit and key checks.

Native `session mint` uses the same owner-only audit file for the signing-key
lookup and any capability probe. Issuance performs no signature. For entries
that require presence at mint, a backend capability report supplies no evidence
of a completed action. An interactive host can approve issuance when the backend
reports no signing presence. A probe failure or an advertised action without
evidence refuses issuance. Unattended invocations never prompt.
The native file backend cannot enforce presence per signature, so `session mint`
refuses signing entries with `requirePresencePerUse`.

Rust `VaultKeeper::mint_signing_lease` accepts a `SigningKeeper<A>` that owns
the configured signing backend and audit sink. It issues a JWE that binds the
backend type, enrolled key reference and public-key fingerprint. The existing
signing lease format uses ML-DSA-87 for detached compact JWS. A legacy lease
without a backend type binds to the native file backend. A legacy `backend-touch`
claim requires reissuance because it could have come from a capability probe.

`VaultKeeper::redeem_signing_lease` returns an opaque handle and a `VaultResponse`.
It charges the existing redemption budget and retains the authenticated lease
and authenticating vault key ID internally. `VaultKeeper::sign_with_handle` consumes
the handle for one attempt, using the trusted embedder as the JWS destination.
Redeem again for another attempt. The Rust raw-backend JWS helper and public
signing-handle claims resolution are removed. `verify_detached_jws` remains an
offline verification operation. The native CLI exposes no signature-producing
command. The `@vaultkeeper/wasm` `HostCustody.sign` method returns a detached JWS.

`SigningKeeper::sign` binds the authorization to the configured backend, key
reference, public-key fingerprint, suite, SHA-384 payload digest, sink and
presence requirement. The keeper acknowledges a decision before custody and
an outcome before handing off the JWS. The legacy adapter rechecks vault-key
eligibility, JTI and key-generation revocation, and expiry before custody, after
custody, and after release acknowledgement. If authority ends or required fresh
presence is absent from the signing outcome, the signature stays inside the
keeper and the audit uses `voided`. An admitted use remains spent. Signing
records use an `attemptId` and the same last-outcome rule as sealed releases.

The native CLI and both SDKs use the keeper for secret storage and deletion.
The native CLI and TypeScript SDK and CLI also use it for live capability
inspection. The TypeScript SDK's `secretExists()` requires an acknowledged
decision and returns only the configured backend's existence result.
Each operation needs its own acknowledged decision before calling custody.
An operation that requires presence first has a separate decision for the live
capability probe. A probe establishes no presence evidence, and a failed or
insufficient probe prevents the requested operation.

The root `@vaultkeeper/wasm` export `HostCustody` takes a configured
`HostCustodyBackend` and a Node audit directory. It drives store, retrieve, delete,
existence, capability inspection, signing-key enrollment, public-key lookup and
signing. It opens no sealed-token state. Capability
inspection can be instance-wide or scoped to a named read or signing operation;
scoped inspection records the target and operation in its digest. Store accepts
bytes in the host backend's encoding, and the callback may use those
bytes until it settles. The TypeScript SDK preserves its string-based backend
API and translates engine refusals to its own error classes. The optional
`retrieve(id)` host callback returns a byte view or `null` for a missing secret.
The keeper records an allow before invoking the read port, takes ownership of
a snapshot of the returned bytes, and acknowledges release before returning
bytes to the SDK. The TypeScript SDK uses this port for `setup()` after
executable trust and any requested live read-capability probe. Failure to
acknowledge a custody decision surfaces as `AuthorizationDeniedError`.

The native CLI and WASM bridge open sealed-token state with
`VaultKeeper::init_governed` and an audit sink. Initial creation and rotation
require acknowledgement before generating and publishing a key. Opening existing
key state only authenticates the sealed-token adapter's state. The adapter still
owns atomic publication, locking and the existing revocation checks. Emergency
vault-key revocation and both native lease revocation selectors attempt their
own records and proceed on audit failure, so an unavailable log cannot keep
existing authority live. Secret deletion requires acknowledgement because deleting
the stored entry leaves already-issued sealed tokens usable.

Administrative records describe admission. They contain no values, key bytes,
or bearer tokens. The keeper length-frames the request digest inputs as it
does for reads. The secret administration domain is
`vaultkeeper-secret-administration-v1`, followed by the backend type, operation
and target. A write or delete includes its presence requirement, and a scoped
probe includes the operation it supports. The sealed-key administration domain
is `vaultkeeper-sealed-key-administration-v1`, followed by the vault directory,
operation, selector and numeric parameter where applicable.

The WASM SDK routes `retrieve()` and the secret accessor's `read()` through the keeper.
For `retrieve()`, the keeper requires an acknowledged allow before custody access and an
acknowledged release before the UTF-8 handoff. If the stored bytes cannot be returned as
UTF-8, the SDK returns a typed encoding failure and the keeper voids the release.
`authorize()` authenticates the JWE, checks its kind and charges the existing per-vault
budget. It returns only redacted metadata and an accessor backed by a pending capability
handle. `read()` remains synchronous. After the audit sink acknowledges the allow and
release, the vault checks the token deadline and the key eligibility it has observed, then
consumes the handle. Published keys are loaded at `authorize()` as before. A failed handoff
withholds the value and voids the release when the sink can accept the void. The charge
belongs to admission and remains spent. An `attemptId` correlates each WASM read's records.

The TypeScript SDK binds the original JWE to a private ciphertext containing the
admitted claims under a capability-scoped key. `authorize()` performs the
existing authentication, key refresh and usage debit. A synchronous call to the keeper
through `HostSealedSecret` acknowledges the decision and release before the
adapter reopens the admitted ciphertext. The adapter checks the deadline at
handoff, and delegated fetch and exec recheck their tokens at dispatch. The
TypeScript CLI's `run` and `exec` use the same synchronous accessor before
launch. Failed releases leave the admission debit in effect. The keeper
length-frames the domain `vaultkeeper-ts-sealed-release-v1`, the operation
(`read`, `fetch`, or `exec`), the JSON string encoding of the asset, and the
original compact JWE. The log records the digest and attempt metadata. The
`HostSealedSecret` adapter takes admission facts from a trusted Node SDK. Its
`SealedSecretKey` supplies a fresh writable copy of the key for each export;
the adapter clears that copy after use, including when decryption fails.

An embedded WASM host must implement `WasmHostPlatform.recordAudit(line: string): true`.
The keeper supplies a schema-versioned JSON line with its newline and no secret value or
bearer token. The callback returns literal `true` synchronously after durable acceptance.
A missing callback prevents vault creation with `AuthorizationDeniedError`. A sink that
throws or fails to acknowledge prevents release with the same error type. The Node host
uses its own owner-only `keeper-audit-node.jsonl`, using `.vka` in the same directory
when the full name exceeds the filesystem's path limit. The Node sink has its own file
and lock. Each record is appended in one write and synced before acknowledgement. On POSIX,
the directory is also opened and synced; inability to open it refuses acknowledgement.
Node's permission model disables fsync, so in that mode the host relies on synchronous file
writes and cannot guarantee directory-entry durability. On Windows directory sync is unavailable.
On macOS the sink removes ACLs with `/bin/chmod`. Node's permission model requires
`--allow-child-process` for this audit sink, including when the custody staging
option `dangerouslySkipAclCheck` is set. This applies to the TypeScript SDK and CLI's
keeper-governed operations as well. On Windows the sink relies on the vault
directory's protection, as do the host's other private files. Unsafe files are refused.
A write cut short leaves an unterminated fragment; the next record starts on a new line, and
readers MUST skip a line that is not a complete JSON record.

The Rust bridge uses `VaultKeeper::authorize_embedded_token` and the move-only `EmbeddedToken`
for the existing handle system. The keeper's `EmbeddedRelease` gates synchronous handoff.
`EmbeddedRelease::for_sdk` binds the TypeScript delivery operation and
`release_to_host` gates the handoff while preserving the host's text encoding.
`Keeper::read_embedded_secret` gates named custody reads while preserving typed backend
failures. `AuditRecord::to_json_line` defines the shared native and WASM record encoding.

### 2.1 Organizing principles (SHOULD BE, normative)

- **Rust custody boundary.** `vaultkeeper-custody` provides secret and signing backends and their host
  interfaces independently of vault orchestration. `vaultkeeper-core` re-exports custody backends,
  host interfaces and shared types for consumers of the core crate.
- **Rust keeper boundary.** `vaultkeeper-keeper` is an independently publishable library for trusted
  embedders. Its current floor supports secret reads from an owned custody backend: it accepts only the
  trusted embedder sink, a configured backend and a nonempty asset. It records the decision before custody
  access and records the outcome before releasing zeroizing material. An unacknowledged audit record
  prevents release. Records contain a request digest and decision metadata, never secret material. The
  keeper exposes neither its backend nor its one-use authorization. This floor does not yet implement
  record leases or policy evaluation; embedders must prevent untrusted code from accessing custody separately.
  The profile adapter exposes the backend type for sealed claims and accepts verified trust from the
  resolver. The audit digest includes the presence requirement when set; `presence-unavailable` denies
  before retrieval and `presence-not-proven` voids the read before release.
  For native sealed-token release, core's `VaultKeeper::authorize_native_token` gives delivery a
  move-only `NativeToken` with no readable handle. `NativeToken::release` binds the authenticated
  claims, vault and host to a trusted `NativeTokenAdmission` port and consumes the keeper's
  `SealedToken`. The keeper's request digest length-frames the domain `vaultkeeper-sealed-env-v1`,
  compact JWE and destination variable using big-endian 64-bit byte lengths. The file stores only
  the digest and attempt metadata. `lease-ended` voids the release on key revocation or expiry.
  `Keeper::store_secret`, `delete_secret` and `inspect_capabilities` dispatch
  typed administrative operations on the owned backend. `apply_vault_key_operation`
  admits a `VaultKeyOperation` and passes the same host and operation to the
  trusted sealed-token adapter. The pre-existing Rust `VaultKeeper::init` and
  custody-only interfaces remain available for legacy or standalone embedding.
  Its public Rust surface is recorded in `crates/vaultkeeper-keeper/public-api.txt` and checked alongside
  the custody and core listings under the surface-artifact gate (§3.5).
- **Rust custody outcomes.** `SecretBackend::{retrieve_with_outcome,store_with_outcome,delete_with_outcome}`
  and `SigningBackend::sign_for_key` return `CustodyOutcome<T>` on success with the value and optional
  asset version and presence evidence. The default secret methods forward to the existing operations and leave
  both fields empty. Existing capability checks continue to describe what an instance can enforce before
  the call. `PresenceEvidence` records the mechanism, Unix seconds of observation, and `vouched_by`, a
  `VouchingParty` from spec 002. The exhaustive custody enum currently permits only Vaultkeeper; other parties
  require a re-checkable evidence payload. `PresenceEvidence` and `CustodyOutcome<T>` are non-exhaustive and
  provide constructors for downstream backends. `PresenceEvidence::per_approval_action()` is true by construction. Custody supplies
  evidence only when the successful operation established that it required its own fresh human action.
  The YubiKey read and store paths report `hardware-touch` vouched for by Vaultkeeper when the successful
  challenge-response reported waiting for a touch and `HostPlatform::unix_time_secs` supplied an observation
  time. Hosts that leave the clock at its default cannot supply this evidence. Asset versions describe revisions,
  so envelope format versions do not populate that field.
- **Signing custody.** Every Rust signing backend implements `sign_for_key` and every TypeScript signing
  backend implements `signForKey`. The backend checks the authorized suite and SPKI fingerprint using
  the same key instance that produces the signature. Its outcome may include a key version and fresh
  presence evidence from that signature. The file and in-memory backends supply key-bound signatures
  without presence evidence.
- **Governed signing.** TypeScript uses the keeper to enroll keys, inspect their public identity, and
  release detached JWS signatures. Enrollment requires an acknowledged decision before any custody call
  and checks the requested suite against the backend's advertised suites before generation.
  SDK typed backend errors retain their identity after a recorded backend failure; foreign errors remain redacted.
  The keeper commits to the key fingerprint, suite, and payload in the attempt digest. It verifies the raw
  signature using a public key whose fingerprint matches that commitment and acknowledges the release
  record before yielding the JWS. A required-presence sign checks the configured backend's signing
  capability before requesting the signature and requires fresh evidence in the signature's outcome.
- **L1 — Everything through `index.ts`.** The public API is exactly the re-exports of `src/index.ts`; a
  symbol not re-exported is not public regardless of file visibility. API Extractor's report is the mechanical
  witness (§2.5).
- **L2 — Capability-token opacity.** A `CapabilityToken` exposes no readable secret: the secret is reachable
  only through a one-time `SecretAccessor.read()`, a signing key never egresses (sign happens backend-side),
  and passing the wrong token kind to `getSecret`/`sign` is a typed refusal. This opacity is a load-bearing
  security property, not an ergonomic detail — no future API may add a token accessor that returns claims.
  A TypeScript capability redeemed from a JWE retains its deadline. At or after that deadline,
  `getSecret` and an outstanding accessor's first `read` refuse with `TokenExpiredError` before
  releasing plaintext. Delegated `fetch` and `exec` refuse with the same error before dispatch
  if any supplied capability has expired.
- **L3 — Typed failures only.** Every thrown error is a subclass of `VaultError`. Plain `Error` is never
  thrown across the public boundary; new failure modes add a `VaultError` subclass, exported from `index.ts`.
- **L4 — Minimal runtime dependencies.** The `vaultkeeper` TS library depends on `jose` for sealed tokens and
  `@vaultkeeper/wasm` for the keeper and file-store migration. `@vaultkeeper/wasm` has no runtime npm dependencies. Other runtime
  dependencies require explicit owner approval (recorded in CLAUDE.md).
- **L5 — Wire and type discipline.** Config/claim JSON is camelCase; public option shapes are
  `exactOptionalPropertyTypes`-safe (no `undefined`-assignable optionals); no `as` casts in the surface.
- **L6 — No subpath exports.** Each TS package has exactly one public entry point — the package root. There
  are no deep-import subpaths (`vaultkeeper/foo`); the conditional `exports` map exposes only the root, and
  everything public flows through `index.ts`. A consumer never reaches into a package's internal file layout,
  so that layout stays free to change without breaking anyone. This is L1 enforced at the package boundary:
  `index.ts` is the surface, and it is the _only_ door.
- **L7 — TypeScript compiler support policy.** The library commits to compiling under the **latest minor of
  each supported TS major** — currently the latest minors of TS 5.x, 6.x, and 7.x — plus `typescript@latest`.
  A CI **test matrix** covers exactly these entries, and a **non-blocking** CI lane tracks the TS **nightly**
  build as an early-warning signal (its failure never gates a PR). The consumer-facing guarantee: the public
  types compile cleanly under every matrix entry. Adding or dropping a supported major is a spec change.
- **L8 — Persistent key initialization.** Wrapping keys, file-store master keys, and initial token state
  are published as complete owner-only files without replacement. Concurrent initializers adopt the
  published state. Reads of existing sealed records report missing key material without creating it.
  Rust `HostPlatform::publish_file_if_absent` and WASM `WasmHostPlatform.publishFileIfAbsent`
  provide the publication guarantee. The mode-aware `write_file_if_absent` and `writeFileIfAbsent`
  methods can also supply it. Custom hosts must implement one of these methods to initialize new
  persistent state. Initialization fails when neither method can provide this guarantee.
  Existence checks recognize directory entries including dangling symlinks, so an unreadable occupied
  state path does not create key material. In the TypeScript library, only a confirmed-absent
  `keys.enc` initializes (issue #383): a `keys.enc` that is not a regular file (read through one
  non-blocking handle, so a FIFO never blocks), a missing, malformed or non-regular `.keys.wrap`
  beside it, a failed authentication, or invalid authenticated content (a previous key without a
  grace expiry or the reverse, or an invalid previous key whose grace period has not expired) fails
  with a decryption error that names the recovery steps and leaves both files byte-for-byte
  unchanged; a previous key whose grace period has expired is dropped unparsed. With no `keys.enc`,
  a `.keys.wrap` that is not a regular file is refused rather than replaced. The TypeScript library
  persists `gracePeriodExpiresAt` as integral milliseconds, rounded up, and bounds
  `keyRotation.gracePeriodDays` so the expiry stays a JSON-safe integer the Rust core can read as a
  `u64`. The Rust core and WASM SDK refuse the same invalid authenticated content (including an
  explicit `"previous": null`, which both runtimes treat as invalid state rather than an absent
  previous key), and report a directory at `keys.enc` or `.keys.wrap` (a host read failing with
  `EISDIR` or `ELOOP`), and a missing or malformed `.keys.wrap` beside an existing `keys.enc`, with
  the same recovery steps (#476). The Rust core rejects a `keyRotation.gracePeriodDays` above
  100,000,000 at config load with the TypeScript wording, and never writes a `gracePeriodExpiresAt`
  above `Number.MAX_SAFE_INTEGER`, so a rotation cannot persist an expiry the next load rejects. They read a finite, non-negative fractional
  `gracePeriodExpiresAt` (older TypeScript versions wrote one) by rounding it up. Deliberate
  divergences from the TypeScript reader: the Rust core and WASM SDK treat a negative
  `gracePeriodExpiresAt`, or one above `Number.MAX_SAFE_INTEGER` (2^53 - 1) once rounded up, as
  invalid state, where TypeScript accepts any number and treats a negative one as an expired grace
  period; and an expired previous key whose `key` is not strict, padded base64 makes the store
  invalid state in Rust and WASM, where TypeScript drops it unparsed (pre-existing; a follow-up
  will align it). While an invalid previous key is still in its grace period, emergency
  revocation and rotation are refused in every runtime; the Rust core's lease revocation, which
  never touches key material, still succeeds and writes the previous key and its grace expiry
  back unchanged. They still read `keys.enc` and `.keys.wrap` by path, so they can block on a FIFO
  there (#476, pending a no-follow, non-blocking host read). WASM publishers borrow the content until their promise settles;
  hosts that retain it must copy it before settlement.
- **L9 — Persistent key-state updates (issue #382).** Token-key rotation and emergency revocation
  (Rust `VaultKeeper::rotate_key`/`revoke_key`, TypeScript and WASM `rotateKey`/`revokeKey`) and
  lease revocations update an existing `keys.enc` by read-modify-write of the authenticated on-disk
  state while holding the cross-process lock `keys.enc.lock`, never from the caller's in-memory copy;
  the instance then adopts the published state. A vault opened before another process revoked or
  rotated a key therefore cannot write the revoked key back, and observes another process's rotation
  (`RotationInProgress`). Updates carry the Rust core's lease-revocation metadata forward unchanged,
  including 64-bit values the TypeScript library cannot represent as numbers, and advance
  `revStateGen` so a validator that saw the update rejects a restored earlier copy. The Rust
  `save_key_state` and the TypeScript `saveKeyState` only create an absent store; an existing store
  fails with a filesystem error (`code: EEXIST`). A corrupt store fails closed with a decryption error
  and is left untouched.
  The lock holds a marker `<epoch ms>-<32 lowercase hex digits>`: a timestamp plus a random
  per-holder nonce, so no two holders' markers are equal (issue #472). Readers also accept the bare
  decimal timestamp written by earlier releases; any other content is malformed. It is published by
  writing the marker to a temporary sibling and hard-linking it into place where the filesystem
  supports links (so it never exists without its marker), and otherwise created exclusively
  (`O_CREAT | O_EXCL`, mode `0600`, in an owner-only directory). Holding the lock means the lock
  file holds the holder's own marker: after creating it, a writer reads it back and treats another
  writer's marker as contention, re-creates it with the same marker if it is missing, and reads
  again (within the wait budget) while it is empty, since an empty lock is one being written right
  now. A writer that finds the lock holding a marker it wrote earlier in the same acquisition (put
  back by a mistaken taker after the writer gave that attempt up) adopts it, and tombstones (see
  below) the marker it had just created in its place, which a taker may still put back. Waiters retry with
  jittered back-off within a 10-second elapsed-time budget
  in every runtime (wasm32 measures it with the JS clock and backs off on the JS event loop's
  `setTimeout`). A lock is abandoned, and the next waiter takes it over with no manual cleanup, when
  its marker's timestamp is more than 30 seconds from now in either direction (the future bound caps a
  backward clock step), when its marker is empty or malformed (a writer killed between creating
  the file and writing its marker, or power loss) and the file's modification time is more than 30
  seconds from now, or when its holder left a tombstone `keys.enc.lock.<nonce>.gone` for it. A
  holder leaves a tombstone for every marker it gave up or whose lock was interfered with (seen
  missing or empty, or not removed by its own release), because a mistaken taker may still put such
  a lock back after its holder has gone; markers are never reused, so a tombstone only ever matches
  an abandoned lock. Takeover is atomic (issue #459): the taker re-reads the marker and modification
  time and stops if either changed, then renames the lock to `keys.enc.lock.<random>.stale` (only one
  renamer can move a given file), deletes what it moved only if that file is itself abandoned by the
  same rules, and otherwise puts it back with an exclusive create that never replaces a lock created
  meanwhile. If the moved file cannot be read, or putting it back fails for a reason other than
  contention, the aside file is left in place (never renamed back, never deleted) and the error is
  returned. After acquiring, a writer deletes aside files and tombstones (only names matching
  `keys.enc.lock.<16 or 32 hex>.<stale|rel|gone>`, and lock-creation staging files
  `keys.enc.lock.<16 hex>.tmp` left by a creator killed before linking; only regular files, never
  following a link or opening a FIFO: `HostPlatform::file_modified_ms` judges the entry itself and
  reports `None` for anything but a regular file, and the entry is read only after it reports a time) whose
  modification time is more than 30 seconds old and whose content, when readable, is stale. Immediately before publishing `keys.enc`, the holder re-reads the lock and `keys.enc`
  and writes nothing if the lock no longer holds its marker or `keys.enc` no longer holds the
  envelope it read (a filesystem error, `permission: "lock"`); the temp file of a failed publication
  is removed. Release reads the lock first and leaves it untouched unless it holds the releaser's
  marker, so a holder that was taken over never moves its successor's lock; its own lock it renames
  to `keys.enc.lock.<nonce>.rel` and deletes only if what it moved holds its marker, putting anything
  else back the same way (issue #473). The protocol needs a genuine atomic rename that fails when the
  source is gone: Rust hosts declare one with `HostPlatform::supports_atomic_rename` (default
  `false`, so a host inheriting the default copy-then-delete `rename_file` fails key-state writes
  with `LockingNotSupported`); WASM hosts provide it as `renameFile`. A
  failed release after a saved update is reported as a filesystem error (`permission: "lock"`) that
  says the update was saved, and the instance has already adopted the saved keys. Rust hosts implement
  `HostPlatform::try_create_lock_file` and, to reclaim empty markers, `HostPlatform::file_modified_ms`
  (default `Ok(None)`: never reclaimed by age); WASM hosts implement the optional
  `WasmHostPlatform.tryCreateLockFile(path, content)`, rejecting with `code: 'EEXIST'` on contention,
  and `WasmHostPlatform.fileModifiedMs(path)`. Hosts without `tryCreateLockFile` can open and read key
  state, but rotation, revocation, and lease revocation fail with `LockingNotSupported`
  (`LockingNotSupportedError`). The native CLI host and `createNodeHost()` implement both.
  In an open vault, each token authorization and mint checks the metadata of `keys.enc` (issue #475).
  The check compares device, inode, file length, and modification time. A matching file uses the
  loaded keys. A change reloads and authenticates the replacement through the existing key-state
  reader without acquiring `keys.enc.lock`. A failed check or load refuses the operation. Rotation
  still allows a previous key during its configured grace period and refreshes its tokens using the
  current key. Emergency revocation makes the retired key ineligible immediately on the next call.
  Rust `authorize` is async and takes the vault's `HostPlatform`; Rust `setup` takes a mutable vault
  reference to refresh its key cache. Persisted token operations require the Rust host's
  `file_fingerprint` method or the WASM host's required `fileFingerprint` callback. Rust hosts
  return `FileFingerprintStatus::Present` or `Absent` for successful checks. The trait default
  returns `NotImplemented`; an implemented method reports filesystem failures as errors. The WASM callback
  resolves to `{ dev, ino, size, mtimeNs }` as bigints, or to `undefined` for an absent target.
  A host missing the capability gets a filesystem error with code `ENOTSUP` and guidance to
  implement the method. An `ENOTSUP` from an implemented stat directs callers to a filesystem
  that reports identities. A WASM callback exception without a filesystem error code points to
  the callback. `createNodeHost()` supplies it. WASM `authorize` returns
  a promise. Vaults initialized with in-memory token keys do not access `keys.enc` for those keys.
  The native CLI's `.token-admission.lock` is an OS
  advisory lock (`flock`/`LockFileEx`), which Node.js and WASM hosts cannot take, so TypeScript and
  WASM key changes take only `keys.enc.lock`. Native token admission therefore re-reads `keys.enc`
  after durably committing a finite-use reservation and fails closed (`KeyRevoked`, the use stays
  spent) if the authenticating key is no longer eligible. A key change from any runtime published
  before that re-read refuses the admission; one published after it is ordered after the admission
  (issue #474); a filesystem error on that re-read is retried once before failing closed. Unlimited
  tokens get one fresh key-state read at admission, unordered against key changes. Native key changes
  additionally wait for in-flight native admissions.
  OS-level lock (issue #459): a Rust host that implements `HostPlatform::try_lock_exclusive(path)`
  (non-blocking; `Ok(Some(guard))` holds the lock until the guard is dropped, `Ok(None)` means
  another holder has it, and the default `Err(LockingNotSupported)` means the host has none) holds
  an OS exclusive lock on `keys.enc.oslock`, beside `keys.enc`, from before it creates
  `keys.enc.lock` until after it has released it, waiting within the same 10-second budget. The
  file is created owner-only (`0600`, restored on the open handle when a restrictive umask strips
  it, including on an existing file this user owns), never through a symbolic link (on Windows,
  never through a reparse point), and is never deleted; the OS releases the lock when its holder
  exits or crashes. Any other `try_lock_exclusive` error fails the write closed. A holder that is
  stalled but alive is never taken over: other native writers wait for it within their budget and
  then fail with a lock timeout. `NativeHostPlatform` implements it with `File::try_lock` (`flock`
  on Unix, `LockFileEx` on Windows) and reports `LockingNotSupported` only when the filesystem has
  no such locks (`EOPNOTSUPP`/`ENOTSUP`, `ENOSYS`), falling back to the marker protocol alone;
  `ENOLCK` (a full lock table, an unreachable NFS lock manager) fails the write instead. The WASM bridge and
  the TypeScript library have no OS lock and run the marker protocol alone; they still exclude, and
  are excluded by, native writers through `keys.enc.lock`. Issue #459 is closed among writers that
  hold the OS lock (on one machine, on a filesystem that honours `flock`/`LockFileEx` across
  processes: not, for example, NFS mounted with `local_lock` or CIFS mounted with `nobrl`, where the
  lock is local to each client, and across machines the 30-second marker staleness also assumes
  clocks within 30 seconds of each other) and narrowed for the rest: the pre-publication check and the `keys.enc` rename
  are two host calls. A lost update does not need a long stall, only ordinary preemption in that
  gap coinciding with a mistaken move-aside of the holder's lock that lets a second writer acquire,
  for example when a lock is recreated between a taker's confirmation read and its rename (a crashed
  holder and three or more waiters) and the taker's put-back loses to a new creator, or lands after
  its holder lost the lock. Writers holding the OS lock never overlap, so this cannot happen between
  two of them; it remains possible when a TypeScript or WASM writer is involved (between two such
  writers, or between one and a native writer). Closing it there needs an OS lock in those runtimes
  or a compare-and-publish primitive, which the WASM host contract cannot offer today. Availability residual: a put-back that lands
  after its holder has gone, when the tombstone write failed, blocks writers until the lock is 30
  seconds old. The guarantees hold only once every writer sharing the config directory runs this
  protocol; an earlier release still deletes by path.

### 2.2 The surface by concept (IS)

**Rust custody values and signing suites.** `SecretBackend::store` accepts `&SecretValue` and
`retrieve` returns `SecretValue`, an owned, zeroizing byte value with redacted debug output.
Text-only boundaries refuse non-UTF-8 secret bytes with `VaultError::InvalidSecretEncoding`.
`SigningBackend::signing_suites` probes the suites a configured backend can create and use; its
default reports none. Each `generate_signing_key` implementation must probe on every call and refuse
an unreported suite with `VaultError::InvalidAlgorithm` before generating or writing key material.

**Store key unlock.** A store key (the file store's `.key` and the config directory's `.keys.wrap`)
rests wrapped under a passphrase: one ASCII line,
`vkkey1:argon2id:<m_kib>:<t>:<p>:<salt>:<iv>:<ciphertext||tag>` (base64 fields), sealed with
AES-256-GCM under an Argon2id-derived key, with the header text as associated data. New keys use
19 MiB, 2 passes, 1 lane; a reader rejects parameters beyond 256 MiB, 8 passes or 4 lanes. A host
supplies the passphrase through `HostPlatform::key_unlock()` (Rust; default locked) or the optional
`WasmHostPlatform.keyUnlock()`. `NativeHostPlatform` and the Node host read
`VAULTKEEPER_PASSPHRASE`; the TypeScript library reads the same variable. A plain 32-byte key file
is read or created only when `VAULTKEEPER_DEV_PLAIN_KEY=1` is set and no passphrase is (development), and `doctor` reports that
mode as a warning. A missing or wrong passphrase fails with `BackendLocked` /
`BackendLockedError` (never a repairable malformed-key error), so a locked store is never
replaced. Both runtimes read each other's wrapped files. A process keeps up to eight unwrapped keys, keyed by a
digest of the exact file bytes and the passphrase, so repeated reads of one file derive once. Entries live until evicted or the process ends.

**File store entry format.** Each entry file holds one envelope, `v2:<iv>:<tag>:<ciphertext>` (base64
fields), sealed with AES-256-GCM under the store key. The associated data is the domain string
`vaultkeeper:file-entry:v2` and a zero byte, followed by the entry id, so an entry opens only under
the id it was written for. The first format, `<iv>:<tag>:<ciphertext>` with no associated data, is
read only by the migrator: retrieving one fails with an instruction to run `vaultkeeper migrate --offline`. The format
lives in the `vaultkeeper-store-format` crate (`no_std`, no file IO), shared by the native core and
the WASM build. Its migrator is a forward-only chain of integer-versioned steps and a pure function:
a serialized vault of still-encrypted entries and the unlocked key go in, the vault in the current
format comes out; versions it does not know are refused, and every entry is authenticated even when
nothing needs upgrading. Both CLIs expose `vaultkeeper migrate --offline [--dry-run]`. The library entry points
are Rust `FileBackend::migrate(dry_run, offline)` and TypeScript `migrateFileStore(options?)`, which reports
`migrated` and `alreadyCurrent`. Both require offline acknowledgement. A dry run takes the same temporary
lock, authenticates the snapshot and reports the would-migrate count without changing entries, backups,
or the format marker. TypeScript delegates the format work to the Rust code in WASM.
The host does file IO and locking. Migration bypasses the process key cache and clears its temporary
copies of unlocked keys and decrypted data, including the WASM copy.

A write-mode migration targets the configured primary store and excludes concurrent secret writers.
The fallback directory `~/.vaultkeeper/file` is outside its scope. Migration preserves signing-key envelopes.
It backs up changed ciphertext to `.backup-v1` and replaces entries atomically one file at a time
after checking that the originals still match. It reads and authenticates every entry from disk under
its id before publishing `.format` and removing all backup copies, including those from earlier runs. The marker commits the
upgrade and disallows migration of any older envelope under a potentially different id. A pre-commit
failure restores the replaced entries and retains their backups. If restoration itself fails, the error
identifies the backup location. When the primary is missing or damaged, an authenticated backup under
its canonical filename can restore it. A marked store can recover only from already-bound ciphertext.
Unexpected or unsafe backup paths fail closed. A post-commit backup unlink failure returns an error and
leaves the marked store available for a later cleanup retry. Delete removes the requested secret's
recovery copies before reporting success, including when only a recovery copy remains.

Store, delete, and both migration modes hold the same exclusive lock throughout the operation.
The process owner in `.vkg` protects the recoverable `.vkm` marker for the full transaction.
Ordinary writes wait for the holder. A competing migration reports a busy store before changing
records or backups. A verified process exit lets the next operation reclaim both locks. Older
releases ignore this protocol and must be stopped before the caller acknowledges offline access.

Before restoring an entry, migration compares its live ciphertext with the bytes that it published.
A mismatch leaves the entry and backup in place and reports the incomplete restore. This comparison
and the subsequent rename are separate filesystem operations. The write lock excludes cooperating
writers across both operations. A writer that ignores the lock can still race between them, so the
caller must enforce the offline requirement throughout the operation.

The Rust `FileBackend::from_config` constructor selects the first enabled
file backend's configured path for encrypted secret storage, falling back to
the host's default file directory when no path is configured. It validates the
complete `VaultConfig` and returns a typed failure before construction when a
direct library caller supplies invalid configuration, including an empty or
whitespace-only file path that could otherwise select the working directory.
Where signing filenames may overlap, new entries use a secret-only suffix and existing
entries in the live signing directory must authenticate under the secret
store's key. The Rust and TypeScript file backends both recognize that
secret-only suffix, so a configured store remains readable, listable, and
deletable across runtimes. The TypeScript backend authenticates established-name
native signing envelopes under the Rust signing domain before excluding them
from secret operations. Signing enrollment selects its own filename when an
established-name entry authenticates as a secret, preserving equal secret and
signing-key ids regardless of which resource was created first. Secret
operations continue to find both kinds of secret entry
after a signing alias changes and protect envelopes at a former signing path
that authenticate with the vault's current signing seal key, including when
the former signing path is the implicit default. An inaccessible
signing path does not block access to a healthy secret store. Filesystem hosts
resolve aliases via
`HostPlatform::canonicalize_path` or `WasmHostPlatform.canonicalizePath` at the
Node bridge. Explicit overrides require this capability. Virtual hosts with
alias-free paths can implement it by returning the input path.
Because an alias check cannot stop a writer of the store directory from
swapping a checked entry for a link or a FIFO before it is read, the Rust core
reads every file-store entry, its `.key` and its `.k.r` repair candidate, and
every signing record (`.enc`, `.sig`) in `signing/` (which a configured file
store can share), through the required
`HostPlatform::read_regular_file(path, max_len)` (WASM: the optional
`WasmHostPlatform.readRegularFile(path, maxBytes)`; issues #467, #471),
matching the TypeScript backend's `readRegularFile`. The host opens the path
once without following a link at its final component, without blocking and
without acquiring a controlling terminal (`O_NOFOLLOW | O_NONBLOCK |
O_NOCTTY`), checks that the opened handle is a regular file of at most
`max_len` bytes, and reads at most `max_len + 1` bytes through it. On Windows
both the native and the Node host refuse a path whose `lstat` is not a regular
file (so a symbolic link or junction), open it normally so a cloud placeholder
is hydrated, and refuse the opened handle unless it has the file identity
`lstat` saw. The native host also refuses a name-surrogate reparse point, an
`AF_UNIX` socket (`IO_REPARSE_TAG_AF_UNIX`) and an app execution alias
(`IO_REPARSE_TAG_APPEXECLINK`), and reads any other reparse point (a Cloud Files
placeholder, a deduplicated or WOF-compressed file, an Azure File Sync, ProjFS
or HSM stub) through, as libuv's `lstat` and the TypeScript library do; a
reparse point whose tag the file system does not report is refused; takes the identity from
`FileIdInfo` (64-bit volume serial number and 128-bit file ID, unique on ReFS),
falling back to `GetFileInformationByHandle` only where the file system does
not support that class; and keeps the inspected handle open until the
identities are compared. A missing path is code `ENOENT`; a link (dangling or
not), directory, FIFO, socket, device or other refused reparse point is a
`FilesystemError` with code `ELOOP`; a file over the cap is code `EFBIG`; a
Windows file system that reports a zero file ID, so the file cannot be pinned,
is code `ENOTSUP`. The cap is 1024 bytes for a `.key` or `.k.r` (an oversized
key is malformed key material, as in the TypeScript library) and 16 MiB for an
entry or signing record; `list` checks a secret-only (`.sec`) entry with a cap
of 0, so a non-empty entry is listed from its `EFBIG` refusal and never read.
`retrieve` fails and `list` omits a link or special file promptly instead of
following or blocking on it, and signing operations on an id whose own record
is a link or special file fail with `ELOOP`. A host that cannot read without
following links fails with code `ENOTSUP` (the WASM bridge does so when a
custom host lacks `readRegularFile`); no read falls back to the
link-following `read_file`. `ENOTSUP` propagates as itself from `list`,
`retrieve`, `store` and `delete` of an existing entry, from every `.key` and
`.k.r` read, from every signing operation, and from the sealed-record scan
that guards creating or repairing a key. The ownership probes that decide
whether a record the scan has already read belongs to another key's domain
treat any read failure, `ENOTSUP` included, as not owned, so the record still
blocks the key (fail closed). The config directory's `.keys.wrap` and
`keys.enc` are still read through links, but the sealed-record scan that
guards creating or repairing `.keys.wrap` reads the entries of `signing/`
without following links: a link or special file there counts as a dependent
record, so the key is not created or repaired.

On Unix, Vaultkeeper gives new persistent key files mode `0600` before writing key bytes, restoring
owner bits that the process umask removed. On macOS, the native CLI, Node/WASM host and TypeScript
library create temporary key files inside a fresh owner-only directory. They remove inherited ACLs
from that empty directory with `/bin/chmod -N`, so the temporary inode starts without inherited grants
and keeps that protection after publication. The native and Node/WASM hosts publish keys through two
operations:

- `write_file` / `writeFile` (the file backend's `file/.key`, and also config, profiles, the trust
  manifest, YubiKey metadata and secret entries) writes a fresh staging file beside the destination,
  flushes it (tolerating filesystems that reject `fsync` with `EINVAL`, `ENOSYS` or `ENOTSUP`), and
  publishes it by atomic rename. A failed write preserves any previous file.
  Descriptors opened on a previous inode continue to see only the previous bytes. An existing
  destination must be a writable regular file, and its parent directory must permit replacement; the
  replacement is owned by the writing user, so a file previously owned by another user changes owner.
  A destination symlink is followed (a chain of links, or a dangling final link) and the real target is
  replaced, leaving the link in place. Because this resolution happens in user space, it applies
  Linux's `fs.protected_symlinks` rule itself: a link in a sticky world-writable directory that is
  owned by neither the writing user, nor root, nor the directory's owner is refused with a filesystem
  error naming the link. As on Linux, a chain of up to 40 links resolves and a longer one fails
  with `ELOOP`. Replacement by
  rename breaks hard links to the destination and fails (`EBUSY`) when the destination is a
  single-file bind mount.
- `write_file_if_absent` / `writeFileIfAbsent` (the wrapping key `.keys.wrap` and signing keys)
  publishes by hard link without replacing an existing file. Ordinary storage can use its existing
  lock-guarded rename fallback on a filesystem without hard links.

When macOS ACL removal fails, staging stops before any bytes are written and the operation returns a
filesystem error with remediation. Both CLIs accept the per-invocation `--dangerously-skip-acl-check`
flag. The TypeScript and WASM SDKs accept `dangerouslySkipAclCheck` in their initialization options.
These options default to false and cannot be supplied in `config.json`. If enabled, the operation may
continue after ACL removal fails and emits a warning for each affected write. The TypeScript SDK passes
the opt-in to the configured backend factory so its file backend can apply the same policy to file-store
and signing keys.

Under Node's permission model, the Node/WASM host uses its vault filesystem grant to set the mode when
descriptor-based `chmod` is blocked and skips the staging `fsync` that the permission model disables.
On macOS, clearing the ACL requires the child-process grant.
This contract assumes the vault owner controls mutation of the storage directory. Reads preserve the
permissions of legacy keys.

The 88 `@public` symbols group into coherent concepts. The owner reviews whether each grouping is complete and
whether membership is intentional.

- **Entry & lifecycle:** `VaultKeeper` (the façade class), `VaultKeeper.init`, `VaultKeeperOptions`,
  `VaultResponse` **⚠ name under workshop** — this operation-metadata wrapper's name collides with the
  adjacent tools' "vault" noun and predates the glossary; the rename is adjudicated at the tiering pass (§2.3)
  (candidate shapes: per-operation result/receipt types). Do not invent the final name here.
- **Setup / identity / trust:** `setup` (**normative clarification:** `setup()` is **per-process
  initialization by the embedding application** — load config, verify caller identity, wire the backend — run
  each time a host process starts; it is **not** one-time user onboarding, which is the CLI's `config init`.
  The _name_ is under workshop for that ambiguity, see below), `SetupOptions` (a discriminated union enforcing
  exactly one of `executablePath`/`skipTrust` — a craft high point, keep as the pattern), `SetupOptionsBase`,
  `approveExecutable`, `checkExecutableTrust`, `setDevelopmentMode`, `ExecutableTrustStatus`,
  `ExecutableTrustRequiredError`, `IdentityMismatchError`.
  Trust-manifest mutations serialize the read, approval check, and atomic publication
  across the native CLI, TypeScript SDK and CLI, and Node WASM SDK (issue #389).
  On POSIX, config directory aliases, including `..` after a symlink, use the
  same manifest and lock as the directory reached by the filesystem. Each
  transaction uses the directory resolved before waiting for the lock for
  both the lock and the full manifest update, even if the alias is retargeted.
  A second first-use commit succeeds idempotently for the same hash and fails
  with an identity mismatch for a different hash in the same namespace.
  Explicit approval appends the hash while retaining previously approved hashes.
  Rust hosts implement `HostPlatform::lock_trust_manifest`, returning the
  resolved directory and a guard that releases the lock on drop. They also
  implement atomic file rename. Rust callers can explicitly approve one hash with
  `identity::manifest::approve_manifest_hash` or supply a batch of approvals to
  `identity::manifest::save_manifest`. Batch saves merge into the current
  manifest under the lock. Existing namespaces retain their stored tier and
  hash order, new namespaces take the supplied tier, and omitted entries or
  hashes have no effect. Custom WASM hosts implement the optional
  `WasmHostPlatform.lockTrustManifest` method and return the resolved directory
  and a synchronous release function. They must coordinate with all writers
  sharing their config directory. Hosts without locking return a
  locking-not-supported error when publishing a new approval. The wrapping-key
  publication primitive below is independent of this lock. Its sequential
  fallback does not permit an unlocked trust-manifest update.
- **Secrets & access tokens:** `store`, `delete`, `secretExists`, `authorize`, `getSecret`, `CapabilityToken`,
  `SecretAccessor`, `SecretTokenMap`, `AccessorConsumedError`, `SecretNotFoundError`.
  The TypeScript `authorize` shares volatile accounting for 10,000 finite-use tokens across vaults using the
  same loaded module. It keeps tracked budgets through expiry and rejects a first finite-use authorization
  with `AuthorizationDeniedError` when every slot is live. Unlimited-use authorizations require no slot.
  JWE redemption, reclamation, and capability use share an expiry clock that honors fractional
  seconds and advances with elapsed time when the wall clock is set back. Expired tokens stay
  expired, and newly issued tokens continue to age. Separate processes maintain independent budgets.
  TypeScript `authorize` accepts `requireUnlimitedUse` to refuse a token carrying a use limit
  with `FiniteUseTokenError` before charging a use or issuing a capability. The TypeScript CLI
  requires this policy for token redemption because its process-local accounting cannot enforce
  a shared budget. The default library behavior is unchanged.
  The Rust core uses the same elapsed-time rule per vault for whole-second JWE claims and handles.
  A JWE minted during clock correction carries the issuing instance's absolute timestamps. Other
  processes evaluate those timestamps against their own clocks, so clock skew can change the
  recipient's effective validity window.
- **Delegated access patterns:** `fetch` returns a detached `Response` with the server's body stream,
  numeric `status`, `ok`, `redirected` flag, response headers, and reason phrase. Native Fetch returns
  `redirected` as false because delegated redirects are rejected. In the response and its clones,
  known whole-secret encodings of an injected secret (raw, Latin-1, URL/percent-encoded,
  base64/base64url including Basic credentials, hex, JSON-escaped, and the value with surrounding HTTP
  whitespace trimmed; each also built from the value's `trim()`, `trimStart()`, and `trimEnd()` forms
  and from the same forms stripped with a wider class adding NUL, U+001C–U+001F, and U+0085, a
  deliberate superset of what Python, Rust, and Go strip; plus the secret with tab/CR/LF removed and
  with C0 controls and spaces stripped from its ends, and those forms with each `\` replaced by `/`,
  the forms the URL parser sends; other URL-parser rewrites such as `.`/`..` path-segment
  resolution and host lowercasing are not covered)
  in a header value or `statusText` are replaced with `[REDACTED]` on a best-effort
  basis, as is the whole of any base64 token whose decoded bytes contain the secret and any IDNA
  (punycode) hostname label whose Unicode form contains it, and a header whose name contains a secret is dropped. A server that transforms or truncates
  the secret, or splits it across headers, is not covered. `url` is the request URL template with each
  placeholder shown as `[REDACTED]`, for diagnostics only. The body is streamed as received and is not
  redacted. The delegated-launch verb **aligns to `run`** (CLI ubiquitous
  language — the library method today named `exec` and its `Exec*` request/result/error types rename to the
  `run` family at the tiering pass, §2.3, so the launcher is spelled `run` in both surfaces), `FetchRequest`,
  `ExecRequest`, `ExecResult`, `redactSecrets`, `REDACTED`, `FetchError`, `ExecError`.
  Delegated `fetch` and `exec` require at least one capability token: an empty token map
  fails with `AuthorizationDeniedError` before the request or command is delegated.
  Each delegated `fetch` authorizes a single request destination. Fetch redirect statuses
  (301, 302, 303, 307, and 308) produce a `FetchError` before any follow-up request, regardless
  of origin or placeholder use. The error carries the unresolved URL template.
- **Signing & leases:** `createSigningKey`, `authorizeSigningKey`, `sign`, `exportPublicKey`,
  `VaultKeeper.verify`, `SigningAlgorithm`, `SigningPublicKey`, `SignRequest`, `SignResult`, `VerifyRequest`,
  `SigningBackend`, `isSigningBackend`, and the signing error family.
  TypeScript in-process capabilities from `authorize` and `authorizeSigningKey` are bound to the
  issuing `VaultKeeper` instance, including when instances share configuration or backend storage.
  A different instance rejects them with `AuthorizationDeniedError` before evaluating their expiry,
  selecting a backend, or dispatching delegated work. For `fetch` and `exec`, the issuer requirement
  applies to every token in a map.
- **Backends & registry:** `SecretBackend`, `ListableBackend`, `PresenceCapableBackend`, `BackendRegistry`,
  `BackendConfig`, `BackendFactory`, `BackendSetupFactory`, `BackendCapabilities`, `getBackendCapabilities`,
  `isListableBackend`, `isPresenceCapableBackend`, `defaultBackendType`, `platformNativeBackendType`,
  `PresenceOperation`, `PresenceRequirementOptions`, the `Setup*` interactive types (`SetupQuestion`,
  `SetupChoice`, `SetupResult`).
  YubiKey inventories derive membership from the record files, not from `metadata.json`. The
  index is still rewritten best-effort after each store and delete, so readers that predate
  record-derived inventory keep seeing new records. It is never read for membership. It is
  consulted only as spelling evidence for legacy filenames that contain U+FFFD. Listing needs
  neither a device touch nor successful decryption. A record is recognized by its envelope version
  marker, so a truncated `2:` or `3:` record still counts and can be removed. Retired `1:`
  (HKDF-SHA-256) records are listed so cleanup can find and delete them, but reads refuse them.
  An ordinary ID is stored at `<hex UTF-8 id>.enc` as a version `2` envelope. An ID whose UTF-8
  filename could have several JavaScript spellings (it contains U+FFFD, or in TypeScript an
  unpaired surrogate) is stored as a version `3` envelope:
  `3:<iv>:<tag>:<ciphertext>:<Base64 UTF-16LE id>`. Version `3` uses the same HKDF-SHA-384 key
  as version `2` and authenticates the ID as GCM AAD. Its filename is `<hex WTF-8 id>.vk3` for
  IDs up to 49 bytes, and `id-<SHA-384 hex of the UTF-16LE id>.enc` otherwise. An older reader
  must upgrade to find or read a version `3` record. Rust addresses Unicode scalar IDs only. It
  reports a record that belongs to a TypeScript-only unpaired-surrogate ID instead of dropping it.
  A legacy U+FFFD filename identifies its record only when a unique index entry with the matching
  filename names the requested spelling. Reads and stores refuse an ambiguous legacy record.
  Delete removes it, unless the index assigns it to a different spelling.
  When a legacy record assigned to the requested spelling and that ID's exact record both exist,
  for example because an older client rewrote the legacy record after the upgrade, reads and stores
  refuse with a decryption error naming the ambiguous generations, and delete removes both. Writers
  must therefore upgrade together for IDs that contain U+FFFD or unpaired surrogates.
  When any candidate cannot be read or identified, `list()` finishes the scan and then fails with
  `InventoryIncompleteError` (TS, WASM) or `VaultError::InventoryIncomplete` (Rust), code
  `inventory-incomplete`. The error carries the identified `ids` and the unidentified `paths`, so
  one bad file neither hides the other records nor disappears silently.
  A file with a record name is unidentified when it is shorter than a version marker, when its
  hash-confirmed ID belongs at a compact name rather than the hashed name it occupies, or when its
  compact-shaped name is not the canonical exact spelling of an ID. Only a record at its ID's
  canonical path is listed, so every listed ID can be retrieved and deleted by that ID.
  Stores write the complete record, and the `metadata.json` hint, to an owner-only (`0600`)
  staging file beside the destination, flush it, and publish it by atomic rename. Staging names do not collide with other hosts'
  staging prefixes. Replacing or deleting a symbolic link leaves its target alone.
  Inventory uses a strict record listing: Rust `HostPlatform::list_dir_for_lowercase_lookup` and
  the optional `WasmHostPlatform.listDirForLowercaseLookup`. Each returns the ASCII-lowercase
  names, accepted by the caller's `include` filter, of regular files, including through symbolic
  links. It also returns candidates whose type cannot be resolved for a reason other than absence,
  so the backend can report them. A missing directory yields an empty list. Other directory
  failures propagate. The default Rust implementation, and the WASM bridge when a custom host
  lacks the method, fail closed with a `FilesystemError` of code `ENOTSUP`. Probes for whether an
  unaddressable exact path is absent use the same strict listing. The native CLI host's
  `list_dir` propagates per-entry errors instead of dropping them. The TypeScript backend treats
  only `ENOENT` and `ENOTDIR` as an absent record path.
- **Config & platform:** `VaultConfig`, `loadConfig`, `getDefaultConfigDir`, `getPlatformDefaultConfigDir`,
  `TrustTier`, `KeyStatus`, `Platform`.
  The optional `policy.leaseSeconds` field is a whole number from 1 through 31,536,000;
  unknown policy fields are refused. The value is validated when the configuration is loaded but is
  not yet applied to issued tokens, whose lifetime still comes from `ttlMinutes`.
- **Doctor:** `runDoctor` / `VaultKeeper.doctor`, `RunDoctorOptions`, `PreflightResult`, `PreflightCheck`,
  `ScopedPreflightCheck`, `PreflightCheckError`, `PreflightCheckErrorKind`, `PreflightCheckStatus`.
- **Error hierarchy:** `VaultError` plus ~30 subclasses — the sole failure surface (L3). **Designed
  addition:** `UnreachableError` — its constructor accepts a `never`, so a missed `enum`/union arm becomes a
  **compile error at the switch site** (the value that should be `never` still has a type, and passing it
  fails to typecheck) rather than a silent fall-through at runtime.

**Signing algorithms are post-quantum only (owner decision, 2026-12-04).** After NSA's December 2026
advisory to move to CNSA 2.0, the owner ruled that anything not quantum-safe is treated as already
compromised. The signing surface therefore supports exactly one algorithm, `ML-DSA-87` (FIPS 204,
security category 5, the CNSA 2.0 signature parameter set), and Ed25519 was removed as a hard break with
no compatibility path:

- `SigningAlgorithm` is `'ML-DSA-87'` in TypeScript and `SigningAlgorithm::MlDsa87` in Rust. The Rust enum
  is `#[non_exhaustive]` and the TS union is documented as open, so further post-quantum algorithms can be
  added later. Classical algorithms (Ed25519, ECDSA, RSA) are not to be added.
- Identifiers are fully-specified JOSE `alg` values (one value names one key type). The JWS `alg` header
  names the key's algorithm. The Rust keeper binds the suite and `kid` before custody and uses them
  to build the protected header. The
  verifier accepts only supported algorithms and parses the public key strictly for the header's
  algorithm; a classical `alg` (including the former `EdDSA`) is a non-verifying signature.
- Keys are SPKI PEM (public) and RFC 9881 seed-only PKCS#8 PEM (private), as `node:crypto` and `jose`
  use. `kid` is base64url(SHA-384(SPKI DER)). The Rust file backend's signing-key seal key is
  HKDF-SHA384 under the `.../signing-key/v2` label. A stored key that is not ML-DSA-87 (for example an
  Ed25519 key from an earlier version) is refused with `InvalidKeyMaterial`, never used.
- Rust signs with the FIPS 204 deterministic variant and Node with the hedged variant, both with an empty
  context. Both verify under either runtime; signature bytes are not reproducible across runtimes.
- The TypeScript packages require Node.js 24.7 or newer (ML-DSA in `node:crypto` and WebCrypto), and CI
  runs on Node 24. The CLI's `key create --type` value is `ml-dsa-87`.

**Hashes are SHA-384 (owner decision, 2026-12-04).** Following the same ruling, every hash vaultkeeper
computes uses SHA-384 (CNSA 2.0), as a hard break:

- Executable identity (`hashExecutable`, `hash_executable`, `ExecutableTrustStatus.hash`, the trust
  manifest and the JWE `exe` claim) is a lowercase SHA-384 hex digest, 96 characters. Hashes recorded in
  an existing trust manifest no longer match, so executables must be approved again.
- The YubiKey backend derives its AES-256-GCM key with HKDF-SHA-384 and writes envelope format version
  `2`. A version `1` entry (HKDF-SHA-256) is refused with a typed decryption error that says to delete and
  store the secret again; it is never decrypted.
- The CLI's token cache file names and the redacted handle fingerprint (`hid_…`) also derive from
  SHA-384.

File-backed signing enrollment publishes the complete encrypted identity with
atomic no-replace semantics. A competing enrollment for the same label receives
the existing duplicate-key error. Rust hosts provide this operation through
`HostPlatform::write_file_if_absent`. The default returns a typed unsupported
error, so enrollment requires a host that implements atomic publication. The
Node WASM host also provides this primitive through
`WasmHostPlatform.writeFileIfAbsent` for shared wrapping-key initialization.
Built-in hosts stage complete bytes before taking the shared directory lock
`.vkl`. While holding it they link the stage into the vacant destination
and remove the staging name before releasing the lock. On a filesystem
without hard links, ordinary storage and key state may use a guarded
check-then-rename under the same lock. The native CLI uses an exclusive rename
where the platform offers it (`renameat2(RENAME_NOREPLACE)` on Linux,
`renamex_np(RENAME_EXCL)` on macOS). Signing enrollment continues to require
atomic no-replace publication.

File-store entries, signing identities, wrapping keys and persistent token state
are checked for multiple hard links on the same open handle that supplies their
bytes. A link count above one makes the inode accessible under a second name.
A reader that sees this count retries only after any publication in progress has
settled. A file that still has multiple links is refused with a filesystem error
and code `EMLINK`, including while confirming a cached token-state fingerprint.
The reader leaves both names in place. Key reads also settle a pending
publication before adopting bytes that an older fallback writer might replace.
The separate revocation-state lock marker is coordination metadata and can have
a temporary staging name.

Replacing or deleting a file-store record also checks for multiple hard links,
including when the filename alone establishes secret ownership. This probe
needs metadata access and does not read the ciphertext. Legacy retirement
checks each record before unlinking it. Mutations that encounter a transient
staging link wait for the publisher to finish before checking again.

Vaultkeeper refuses to read, replace, or delete a trusted file if the hard-link
check finds another name for it. The check is separate from any write, rename,
or unlink that follows. A hard link added in that interval by a process running
as the store owner or with administrator rights can escape the check. Such a
process can generally read the files directly even in an owner-only store
directory.

When an interrupted publication leaves two names, stop vaultkeeper writers
for the storage directory. Compare the file identity (device and inode, or
volume and file ID on Windows) of the reported path and suspect staging file.
Resolve any symbolic links in the reported path before searching. On macOS or
Linux, `find "<mount-point>" -xdev -samefile "<file>" -print` lists names on
the same filesystem that the current user can discover. On Windows,
`fsutil hardlink list "<file>"` lists names on the volume.
If the second name is a verified staging alias of a trusted file, remove
only that alias and retry. Otherwise restore the original from a trusted
backup as an independent file. For key material, use the matching backup for
the data it protects. Upgrade all writers using a shared store before resuming
concurrent publication. An older publisher may expose a staging alias without
holding `.vkl`, so the updated reader can temporarily refuse it until the older
writer unlinks its stage.

The lock is published as a complete directory containing its
writer's unique marker, read without following symlinks or blocking on special
files and capped at 256 bytes. After an interruption, a local writer can
reclaim the marker of a process whose exit it can verify in the same boot and
PID namespace (Linux) or boot session (macOS). A lock that stays held for the
10-second wait budget fails with a typed filesystem error (`permission: 'lock'`,
code `EEXIST`) that names the `.vkl` path and its owner, and says the lock can
be deleted when no vaultkeeper process is using that directory.
File-backed deletion is authoritative across the current store and the pre-#99
`$HOME/.vaultkeeper/file` lookup source. That source applies only to the
implicit default storage directory when the config directory is the machine
default, compared by identity (path resolution and symlinks), not spelling; a
custom config directory or a configured file `path` never reads, lists or
deletes it. Rust hosts expose that source through
`HostPlatform::legacy_file_store_dir`; the WASM bridge's optional
`WasmHostPlatform.legacyFileStoreDir` supplies it to embedded hosts. Such hosts
also resolve directory aliases through `HostPlatform::canonicalize_path` /
`WasmHostPlatform.canonicalizePath`, preventing one physical store from being
unlinked twice. Deletion removes legacy copies (`.sec` and `.enc`) before the
current entry, and publishes a current-store `<hex id>.del` marker before
removing anything when no current entry exists, or before removing the current
entry when the legacy store cannot be probed or unlinked, so partial failure
cannot expose a retired value and a later store takes precedence over the
marker without being removed by the older deletion. A marker holds only a
versioned payload, never ciphertext, so it is not a sealed record and never
blocks key creation or repair. Any existing entry at the marker name (even a
non-file) already suppresses, so publication is skipped rather than failing.
Legacy-store names are unlinked without signing-ownership classification by the
Rust core, since that store is never a native signing directory. A current
entry that is a link (or other non-regular file) is never followed or removed:
with the legacy source active, deletion first publishes the marker and unlinks
the legacy copies where it can, then refuses with `ELOOP`, telling the caller to
remove the link and run delete again. The machine-default comparison resolves a
missing config directory through its nearest existing ancestor (a `..` in the
missing tail never matches), and an empty or relative home grants no legacy
source. Markers are kept, not cleaned up. Signing enrollment requires
hard-link support on the built-in hosts when it publishes an identity or must
create or repair its wrapping key. Repair of a malformed key during a write
selects one complete candidate atomically. A write never repairs a malformed
key, nor creates one in place of a missing key, while a record sealed under it
exists (`file/*.enc` and `file/signing-keys/*.enc` for the file store's `.key`;
`keys.enc`, legacy `signing/*.enc` identities, and current `signing/*.sig`
identities for `.keys.wrap`), or while a record location
cannot be inspected; it fails with a typed decryption error instead, in every
runtime. Opening existing sealed state
never triggers repair. A later writer can finish an interrupted repair
using that candidate after rechecking the active key. Each repairer installs a
private staging file with the selected bytes, so reusing the shared candidate
path cannot cause a delayed writer to install a different key.

**Names under workshop (⚠ owner-flagged, decision deferred — no surface change yet):**

- `VaultResponse` — the "vault"-noun collision above; rename resolved at the tiering pass (§2.3).
- `setup` (the name) — reads like one-time onboarding but denotes per-process initialization (see the
  clarification above); the name is under review even though the semantics are settled.
- **development mode** (`setDevelopmentMode`, CLI `trust dev-mode`) — the owner is not settled on the naming
  ("I'm not sure I love it"); flagged for a later naming decision. No rename lands here.

**Completeness gap (BROKEN-L1):** there is **no profile / resolution surface in the TS library** — profile
schema and `resolve_profile` live in `vaultkeeper-core` (and are reaching the CLI), but the embedding library
persona (§2.4) has no typed entry point to load a profile or materialize a resolved environment. Under
single-core consolidation (#234) this should surface as a host-layer API over the core. **Flag: design it,
don't let it arrive by accretion when a consumer files for it.**

### 2.3 Stability tiers (BROKEN — the accretion finding)

**IS: 88 `@public`, 0 `@beta`, 0 `@alpha`.** The entire surface is committed-stable by default. That is
accretion, not craft: a symbol is `@public` because it was exported, not because it was chosen for a 1.0
compatibility promise. **SHOULD BE:**

- `@public` — conventional SemVer stability commitment; breaking it is a major-version event.
- `@beta` — intended-public, shape may still change before promotion; opt-in acknowledged.
- `@alpha` / `@internal` — not for external use; may change or vanish any release.
- **Promotion policy:** `@alpha → @beta → @public` only by an explicit PR that names the symbol and updates
  this spec; nothing reaches `@public` by default.
- **Breaking-change policy (tested in CI).** The tiers are only meaningful if the compatibility promise each
  makes is _enforced_, so the project adopts a **defined breaking-change policy** gated in CI via
  [@api-extractor-tools/change-detector](https://github.com/mike-north/api-extractor-tools/tree/main/tools/change-detector).
  Enforcement grows to an **API report per maturity stage** — `internal`, `alpha`, `beta`, `public` — and the
  change-detector applies each stage's rules to its report: a breaking change to a `@public` symbol fails CI
  unless the PR is a deliberate major-version event, while lower stages permit the churn their contract allows.
  This turns "don't break `@public`" from a review-time judgment into a mechanical gate.

**Named craft-vs-accretion judgment calls (owner adjudicates):**

| Symbol(s)                                                                             | Question                                                                                        | Recommendation                                                                                         |
| ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `BackendRegistry` (`@internal` methods visible in the class)                          | The class is `@public` but carries `@internal` members — a leaky boundary.                      | Split the public construction/registration API from internal dispatch; keep only the former `@public`. |
| `Setup*` interactive types (`SetupQuestion`/`Choice`/`Result`, `BackendSetupFactory`) | Public because interactive backend setup needed them — a real but _unstable_ extension surface. | `@beta` until the plugin-backend setup flow is 1.0-frozen.                                             |
| `is*Backend` type guards                                                              | Public convenience or committed contract?                                                       | `@public` — they are the sanctioned way to narrow a `SecretBackend`; keep, document.                   |
| `TestDoubleMisuseError`                                                               | A test-shaped error in the main library surface.                                                | Verify it is thrown by production paths; if only by test doubles, move to `@vaultkeeper/test-helpers`. |
| `redactSecrets` / `REDACTED`                                                          | Internal helper or public utility?                                                              | `@public` — useful to embedders scrubbing their own logs; keep.                                        |

The tiering pass is a **pre-1.0 gate**: freezing 88 symbols as `@public` without this review commits us to
compatibility on surface we never deliberately chose.

### 2.4 Integration personas (SHOULD BE)

| Persona (product brief)                                 | Primary surface                                                                          | Status                                                                                                                                                                     |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Tool user** (unmodified tool via CLI)                 | Part 1 — `run`/`secret store`/`profile`                                                  | served (`run` landed)                                                                                                                                                      |
| **Library / tool author** (embeds vaultkeeper)          | `VaultKeeper` façade + access patterns + `SecretBackend` for a custom store              | served for secrets/signing; **gap: profile resolution (§2.2 BROKEN-L1)**                                                                                                   |
| **Backend author** (new OS/store)                       | `SecretBackend` + `BackendRegistry` + `Setup*` + capability/signing extension interfaces | served; stabilize `Setup*` (§2.3)                                                                                                                                          |
| **Redemption-endpoint consumer** (future, any language) | —                                                                                        | **no designed entry point.** The local redemption socket (env-epic §7) is the intended home; until it is specced, this persona has no surface. **Flag, do not improvise.** |

### 2.5 Governance loop (SHOULD BE)

Two gates, one rule.

- **Mechanical gate (exists, growing):** the per-package `api-report/*.api.md` is regenerated and diff-checked
  in CI; a surface change that does not update the committed report fails the build. This catches _that_ the
  surface changed. It grows to a **per-maturity-stage report** (`internal`/`alpha`/`beta`/`public`, §2.3) with
  [@api-extractor-tools/change-detector](https://github.com/mike-north/api-extractor-tools/tree/main/tools/change-detector)
  gating each stage's breaking-change rules — so the gate catches not just _that_ the surface changed but
  whether the change is _allowed_ at that symbol's committed stability.
- **Design gate (this spec):** §2.1–§2.4 (and Part 1 for the CLI) say _whether the change is well-formed_.
- **The connecting rule (G-L):** a surface-changing PR updates **both** the api-report **and** this spec — the
  mechanical diff proves the change happened; the spec diff proves it was designed. A PR that moves one
  without the other fails review. This is the same E1 discipline as the CLI, applied to the library, and it is
  what turns "the surface evolved organically" into "every surface change is a reviewed design decision."

Part 3 completes the committed-artifact set this rule operates on (the Rust API listing and the help
snapshots), adds the vocabulary dimension, and states the single overarching gate (§3.5) that generalizes this
loop across every surface artifact.

---

## Part 3 — Enforcement artifacts & vocabulary governance

The gates in §1.4/§2.5 rest on **committed surface artifacts** whose diffs make change visible. Part 3
completes that artifact set (Rust API, help text), adds the product **glossary** the owner authors, and states
the overarching rule that binds them.

### 3.1 Rust public-API snapshot (SHOULD BE)

The `api-report/*.api.md` gate covers only the TypeScript packages. The Rust core has no equivalent, so
`vaultkeeper-core`'s public surface can drift silently — unacceptable under single-core consolidation (#234),
where the core _is_ the surface every host re-exposes.

- **Tool: `cargo public-api`.** Evaluated against `cargo-semver-checks`: the latter is a _breaking-change
  lint_ (it explains why a change is semver-major) but does **not** emit a committed, reviewable listing;
  `cargo public-api` produces exactly the "list the public API to a text file, diff it in CI, update via an
  env var" workflow that mirrors `check:api-report`. **Pick `cargo public-api`** as the snapshot gate;
  `cargo-semver-checks` is an optional _later_ addition as a semver guard, not a substitute.
- **Scope:** `vaultkeeper-core` (mandatory — the consolidation surface). `vaultkeeper-cli` has no library
  surface to snapshot (it is a binary; its surface is the CLI, Part 1). The **wasm crate's exported bindings**
  are already partly covered by the existing wasm-export-fingerprint script (env-epic/consolidation context) —
  **integrate, do not duplicate**: the fingerprint script asserts the _set_ of wasm exports; the
  `@vaultkeeper/wasm` `api-report` covers the _TS_ shape; `cargo public-api` need only cover the native Rust
  crate. State this three-way split in the spec so no one adds a redundant fourth check.
- **Artifact + script:** a committed `crates/vaultkeeper-core/public-api.txt`; `pnpm check:rust-api`
  regenerates into a temp file and diffs (CI-enforced, exactly like `check:api-report`); `pnpm
generate:rust-api` updates the committed file.
- **Operational cost, stated honestly:** `cargo public-api` builds rustdoc JSON, which requires a **pinned
  nightly toolchain**. Pin it in a toolchain file (the repo already pins the wasm toolchain — same pattern,
  precedent exists), so the snapshot is deterministic and a nightly bump is a deliberate, reviewed event.

### 3.2 CLI help-text snapshots (SHOULD BE)

`--help` output is the CLI's _rendered_ surface — the wording a user reads. A flag rename, a description
edit, or a reordered subcommand is invisible to the api-report gates but is a real surface change. Golden
help snapshots make every such change a reviewable diff that fails CI until deliberately regenerated.

- **Coverage:** `--help` for the top-level command and **every** subcommand, for both CLIs while the TS one
  lives (its retirement removes its snapshots, itself a reviewable diff).
- **Typed surface, not just names (owner requirement).** The `--help` output — and therefore the snapshot —
  **must render the value type / placeholder of every positional and flag** (e.g. `--ttl <SECONDS>`,
  `PATH`, `--set <VAR=SECRET>`), not the bare flag name. The snapshot then pins the _typed_ surface: a change
  to an argument's expected type or placeholder is a surface change and shows up as a reviewable diff, exactly
  like a rename.
- **Host: dedicated golden files, not the conformance corpus.** The conformance corpus is behavior cases
  (argv/stdin → stdout/exit); help text is large multi-line rendered output better held as one golden file
  per command, mirroring the `docs/api/` generate-and-diff pattern. Layout:
  `crates/vaultkeeper-cli/tests/help/<command-path>.txt` (e.g. `lease-issue.txt`).
- **Determinism (the real engineering point):** clap renders width-dependently and embeds the crate version.
  The regen and check **must** pin rendering: set a fixed terminal width (`COLUMNS`/clap `.term_width(80)`)
  and **normalize the version token** to a placeholder (`<VERSION>`) before writing/diffing, so a version bump
  or a CI terminal-width difference does not spuriously fail the gate. Without this the snapshots flap and get
  disabled — specify it or the gate rots.
- **Script:** `pnpm generate:cli-help` writes the goldens; `pnpm check:cli-help` regenerates to temp and
  diffs. CI-enforced.

### 3.3 Product glossary (NORMATIVE — owner-authored)

The canonical vocabulary. Each term has a one-line definition and its **sanctioned surface names** (CLI nouns,
API type names, claim fields). Drafted here from the de-facto usage in code and the frozen specs; **the owner
edits and ratifies each line.** Tensions are flagged **⚠ OWNER-DECIDES**, not resolved silently.

| Term                                   | Definition                                                                                                                                                    | Sanctioned surface names                                                                                    | Notes / tension                                                                                                                                                                                                                                                                                                                             |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **vaultkeeper**                        | The product and the semantic core.                                                                                                                            | product name; `VaultKeeper` (the orchestrator class)                                                        | ⚠ OWNER-DECIDES: is bare **"vault"** a sanctioned noun for the product, or only in compounds (`vault key`)? And is **"keeper"** ever standalone? _Rec:_ product = "vaultkeeper"; `VaultKeeper` = the type; "vault" only adjectivally.                                                                                                       |
| **secret**                             | The protected value at rest/in a backend.                                                                                                                     | `secret` (CLI noun, see B2); `materialize: "secret"`; `SecretBackend`, `SecretNotFoundError`                | ⚠ OWNER-DECIDES: **secret vs value.** `store(name, value)` uses "value" for the raw string. _Rec:_ "secret" is the domain noun; "value" only as the raw-string parameter.                                                                                                                                                                   |
| **lease**                              | A serialized, expiring, revocable capability presented back to the issuer to redeem.                                                                          | `lease` (CLI namespace); `materialize: "lease"`; "signing lease"; `LeaseToken` (wire-form type, §3.3.1 r.7) | House term (env-epic rev 5), ratified §3.3.1 r.1. `session` retired (r.2). See issue/redeem/revoke.                                                                                                                                                                                                                                         |
| **token**                              | A wire-form credential (compact JWE) or the opaque in-process handle to authorized claims.                                                                    | `--token` (CLI `run`); `LeaseToken` (né `CapabilityToken`, §3.3.1 r.7); "JWE token"                         | Resolved (§3.3.1 r.7): "token" = the JWE wire form; the lease's wire-form and in-process handle types are both `LeaseToken` (`CapabilityToken` renamed in the tiering batch). "lease" = the expiring/revocable capability as an issued artifact; a redeemed lease is _held as_ a `LeaseToken`.                                              |
| **capability**                         | The abstract authority a token/lease confers; separately, a backend's advertised security feature.                                                            | `CapabilityToken`; `BackendCapabilities`, `backend capabilities` (CLI)                                      | ⚠ OWNER-DECIDES: two senses (conferred authority vs backend feature-set) share the word. _Rec:_ keep both, documented; they never co-occur ambiguously.                                                                                                                                                                                     |
| **grant**                              | —                                                                                                                                                             | **BANNED as a vaultkeeper term** (retired for "lease", env-epic rev 5).                                     | ⚠ OWNER-DECIDES the exception: "grant" is 1Password's own term for its Mach-port authorization (consolidation §2). _Rec:_ allowed **only** when describing 1Password's external mechanism; never for a vaultkeeper artifact. Banned-terms lint (§3.4) encodes this scope.                                                                   |
| **issue / redeem / revoke**            | The lease lifecycle verbs: issue (create), redeem (present back to the issuer for its accounted, at-most-once effect), revoke (kill).                         | `lease issue`, `lease redeem` (designed), `lease revoke`                                                    | Ratified §3.3.1 r.3 — `mint` replaced by `issue`; `redeem` names the effect at the issuer, not the gesture.                                                                                                                                                                                                                                 |
| **minting key**                        | The key that signs (mints) leases.                                                                                                                            | (no surface name yet)                                                                                       | ⚠ OWNER-DECIDES — **most ambiguous term.** Is the minting key the **vault key** (the AES/KeyManager key that seals leases) or a distinct signing key? _Rec:_ define precisely before it reaches any surface; today the vault key both encrypts state and mints leases — if that stays, "minting key" = "vault key" and one term should win. |
| **vault key**                          | The `KeyManager` key sealing key-state and lease JWEs.                                                                                                        | internal; `rotate-key`, `revoke-key` (CLI)                                                                  | See minting key.                                                                                                                                                                                                                                                                                                                            |
| **signing key**                        | A key with one signing suite, fixed at creation, that a signing lease authorizes use of (private half never leaves the backend). Existing keys use ML-DSA-87. | `createSigningKey`, `authorizeSigningKey`, `SigningBackend`; `signingKey` (profile entry)                   | Distinct from vault key; keep separate.                                                                                                                                                                                                                                                                                                     |
| **presence**                           | A human-in-the-loop approval at the moment of an operation.                                                                                                   | `--require-presence-per-use` (CLI, see B5); `PresenceOperation`, `PresenceCapableBackend`; `pres` claim     | ⚠ OWNER-DECIDES: **presence vs `perApprovalAction`** (the assurance-claim field). _Rec:_ "presence" is the user/product term; `perApprovalAction` is the assurance wire field — document them as the same concept at two layers.                                                                                                            |
| **backend**                            | A storage adapter for a specific OS/store.                                                                                                                    | `backend` (CLI noun); `SecretBackend`, `BackendRegistry`                                                    | Stable.                                                                                                                                                                                                                                                                                                                                     |
| **custody**                            | The layer that holds material in a backend and operates on it. Returns material to whoever calls it; makes no decision.                                       | (layer name; crate and package names per spec 003 §8.1 when they land)                                      | Ratified §3.3.3 r.1. Spec 003 §2.                                                                                                                                                                                                                                                                                                           |
| **keeper**                             | The layer, and the single point, that decides, remembers and records every use.                                                                               | (layer name; crate and package names per spec 003 §8.1 when they land)                                      | Ratified §3.3.3 r.1, r.2. Spec 003 §3.                                                                                                                                                                                                                                                                                                      |
| **delivery**                           | The layer that puts material into a sink for a caller that never receives it.                                                                                 | (layer name; crate and package names per spec 003 §8.1 when they land)                                      | Ratified §3.3.3 r.1. Spec 003 §4.                                                                                                                                                                                                                                                                                                           |
| **profile**                            | The named, committable **policy contract** for a launched context (var → source → materialization → policy).                                                  | `profile` (CLI noun); profile YAML (`.json` accepted, §G9)                                                  | Ratified §3.3.1 r.8. Defines an environment; never the reverse.                                                                                                                                                                                                                                                                             |
| **environment**                        | The **resolved output** a profile produces at launch — the materialized var set. **Not** an artifact name.                                                    | (none — banned as an artifact name, §3.3.1 r.8)                                                             | "A profile defines an environment," one-directional.                                                                                                                                                                                                                                                                                        |
| **entry**                              | One binding within a profile.                                                                                                                                 | `--entry` (CLI); profile `entries` map                                                                      | Stable.                                                                                                                                                                                                                                                                                                                                     |
| **materialize / materialization mode** | How an entry resolves: to a secret value or to a lease.                                                                                                       | `materialize: "secret" \| "lease"`                                                                          | Stable (env-epic rev 5).                                                                                                                                                                                                                                                                                                                    |
| **rung**                               | A level of the adoption gradient (plaintext → resolved env → lease).                                                                                          | docs/product only                                                                                           | Internal framing term; ⚠ OWNER-DECIDES whether it appears in any user surface or stays product-doc-only.                                                                                                                                                                                                                                    |

#### 3.3.1 Adjudicated rulings (owner, 2026-07-23) — supersede the ⚠ markers above where they overlap

1. **`lease` — RATIFIED** as the artifact's name. Definition: _an encrypted, self-expiring,
   issuer-revocable authorization that confers scoped use without possession, and has effect
   only when redeemed back to the vault that issued it._ Rationale of record: self-expiry as
   the inherent, default-safe property (CS lease prior art — DHCP, distributed-systems
   leases), which no alternative (token/grant/ticket/pass/permit) carries intrinsically.
   `capability` remains the _concept_ one layer up; `lease` is the artifact.
2. **`session` — RETIRED as a noun.** It named nothing in the system (no session object, id,
   or state); every property it gestured at lives on the lease (`exp`, `pres`,
   injected-at-launch). Docs may describe the launch-wrapper _pattern_ in prose; no surface
   name uses it. CLI namespace `session` → **`lease`**, deprecated aliases until 1.0.
3. **Lease verb set — `issue` / `redeem` / `revoke`.** `mint` replaced by `issue`
   (CLI: `lease issue`); `redeem` kept over "present" because it names the _effect at the
   issuer_ (accounted, at-most-once semantics), not the gesture; `revoke` unchanged
   (`--jti` scalpel / `--key` guillotine).
4. **`vault key` — RATIFIED as the single name** for the credential that seals stored state
   and issues leases; **"minting key" retired** (it existed only to rhyme with the retired
   verb, and was the glossary's flagged top ambiguity). "Issuing key" is likewise rejected —
   one key, one name, and its role is self-explanatory in a project called vaultkeeper.
5. **Presence-flag ripple (G3):** the scope-suffix family follows the verb change —
   `--require-presence-at-issuance` (not `-at-mint`; "at-issue" rejected for the English
   idiom collision). `--require-presence-per-use` unchanged.
6. **Banned-terms additions** (§3.4 list): `mint`/`minting` and `session` banned from
   surface artifacts where lease vocabulary applies; `grant` ban stands.
7. **`LeaseToken` — RATIFIED** as the name of the lease's **serialized wire-form** type
   (consistent with the prior ruling that _token = the wire form_). The in-process handle
   `CapabilityToken` **renames to `LeaseToken`** in the tiering batch (§2.3), so one name
   spans the artifact's wire and handle forms and the retired "capability"-prefixed name goes
   away. Until that batch lands, `CapabilityToken` is the deprecated spelling.
8. **`profile` / `environment` — RATIFIED as a directional pair.** A **profile** is the named,
   committable **policy contract** for a launched context (which secrets it draws, at what
   trust, for how long). An **environment** is reserved for the **resolved output only** — the
   materialized var set a profile produces at launch. The relation is one-directional: _a
   profile defines an environment_, **never** the reverse. "environment" is therefore **banned
   as an artifact name** (no `environment` file, type, or CLI noun); it names only the resolved
   result. Added to the §3.4 banned-terms list.

#### 3.3.2 Vocabulary in use

The ratified vocabulary, shown in ordinary sentences — the register docs and help text should match:

> Store your GitHub token as a secret once; from then on, run gives each tool a lease instead of the key.

> A profile defines the environment a command launches with — which secrets it draws, at what trust, for how long.

> At launch, vaultkeeper issued a signing lease under the vault key; the agent redeems it for each signature until it expires.

> The lease had expired, so redemption was refused — launch again with presence to issue a new one.

> lease revoke --key release-signer kills every outstanding lease under that key, instantly.

> trust status ./deploy.sh reports whether trust is intact — the script still hashes to what you approved.

#### 3.3.3 Adjudicated rulings (owner, 2026-12-14 and 2026-12-15) — layers, leases, signing suites

These rulings are recorded from the owner's decisions on the layer-split design. The design itself is
`docs/specs/003-layer-split.md`.

1. **`custody` / `keeper` / `delivery` — RATIFIED (2026-12-15)** as the names of the three layers. Each
   names the promise the layer makes about who receives protected material: custody returns it to whoever
   calls, the keeper returns it to trusted embedding code after a recorded decision, and delivery puts it
   into a sink and returns it to nobody. The dependency direction is delivery → keeper → custody.
2. **"keeper" standing alone** now has a meaning, which answers the ⚠ on the **vaultkeeper** row: it is the
   layer in r.1 and nothing else. "vault" remains adjectival only.
3. **One kind of lease (2026-12-14).** A lease is a record held by the running keeper, and its token is an
   opaque reference to that record. Sealed JWE leases and the **vault key** are retired. This supersedes
   "encrypted" in §3.3.1 r.1, the **token** row's "compact JWE", and §3.3.1 r.4, **from the change that
   implements spec 003 §6** and not before. Until that change lands, those rows describe the shipped
   behaviour and stand as written.
4. **Signing suite per key (2026-12-14).** A signing key declares its suite, the default is post-quantum,
   and a verifier pins the key and its suite together (spec 003 §7). This supersedes "the ML-DSA-87 key" in
   the **signing key** row from the change that implements it.

### 3.4 Vocabulary as lintable surface (SHOULD BE)

A `check:vocabulary` scan makes vocabulary drift fail CI the way surface drift does.

- **Scope: the committed surface artifacts only** — `api-report/*.api.md`, the §3.1 Rust API listing, and the
  §3.2 help snapshots. **Not** arbitrary source or comments (too noisy; the goal is _surface_ vocabulary, and
  the surface artifacts are exactly the reviewed, canonical text). This keeps the check precise and its
  failures meaningful.
- **Banned-terms list — lives beside the glossary** (`docs/specs/vocabulary.banned.toml`), one row per rule:
  `{ term, canonical, scope: "all" | <artifact-glob>, exception?: <regex/context> }`. Example: `{ term =
"grant", canonical = "lease", scope = "all", exception = "1[Pp]assword" }` encodes the §3.3 grant ruling.
- **Failure = a named diff:** the check prints the artifact, line, banned term, and canonical replacement —
  the same reviewable-diff experience as the surface gates. New banned terms are added by the owner as
  vocabulary decisions land: the ratified `CapabilityToken` → `LeaseToken` rename (§3.3.1 r.7) makes
  `CapabilityToken` a deprecated term with a migration window, and `environment` is banned as an _artifact_
  name (§3.3.1 r.8) — flagged wherever it appears as a file/type/CLI-noun rather than the resolved output.

### 3.5 The overarching surface-artifact gate (NORMATIVE)

**Any PR whose diff touches a committed surface artifact — `api-report/*.api.md`, the Rust public-API listing,
or a help snapshot — is _by definition_ a surface change.** It therefore:

1. **requires the corresponding spec section and/or glossary updated in the same PR** (Part 1 for a CLI
   change, Part 2 for a library change, §3.3 for a vocabulary change), and
2. **carries explicit owner-level review scrutiny** — a surface change is a design decision, reviewed as one.

The snapshots make a surface change **impossible to do invisibly**; this rule makes it **impossible to do
accidentally**. Together they are the whole governance intent: the surface evolves only by deliberate,
reviewed, spec-tracked decisions.

### 3.6 Decomposition (enforcement + glossary)

Mechanical enforcement items (mid-tier) are separated from owner-in-the-loop glossary authoring, per the
different kind of work each is.

| #   | Item                                                                                                                                                              | Kind              | Flag |
| --- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------- | ---- |
| S1  | `cargo public-api` snapshot for `vaultkeeper-core` + `check:rust-api`/`generate:rust-api` + pinned nightly toolchain file; wire into CI beside `check:api-report` | mechanical        | [M]  |
| S2  | CLI `--help` golden snapshots (both CLIs) + `check:cli-help`/`generate:cli-help` with pinned width + version normalization                                        | mechanical        | [M]  |
| S3  | `check:vocabulary` lint + `vocabulary.banned.toml` format, scoped to the surface artifacts (S1/S2 outputs + api-reports)                                          | mechanical        | [M]  |
| S4  | **Glossary authoring & ratification (§3.3)** — owner resolves each ⚠ OWNER-DECIDES tension; seeds the banned-terms list from the rulings                          | owner-in-the-loop | [S]  |
| S5  | Wire the §3.5 gate into the PR-review checklist / CODEOWNERS so a surface-artifact diff routes to owner review                                                    | mechanical        | [M]  |

**Sequencing:** S1/S2 are independent and can land first (they only add gates, break nothing). S3 depends on
S1/S2 existing (it scans their outputs) and on **S4** for its initial banned list — so S3 lands its
_mechanism_ early but its _rules_ follow the owner's glossary rulings. S4 gates the vocabulary decisions the
whole of §3.3/§3.4 encodes and is the item the owner most wants to own.

---

## Appendix — register key

**IS** rows/tables are inventory from `origin/main` @ `87c615f`. **SHOULD BE** items (`G*`, `L*`, `E*`, and
Part 3's rules) are normative rules feature work must satisfy. **BROKEN** rows (`B*`, `BROKEN-L*`) are current
divergences with a disposition the owner approves, defers, or vetoes line by line. **⚠ OWNER-DECIDES** rows in
the glossary (§3.3) are vocabulary tensions surfaced for the owner to rule on, each with a recommendation he
may accept or overturn — this is the artifact the amendment most wants him to author. **S\*** items (§3.6) are
enforcement/glossary work, mechanical gates separated from owner-in-the-loop ratification. In-review CLI rows
(`lease redeem`) are proposals; they must satisfy the grammar _before_ landing, which is the point of
reviewing them here rather than after. (`run` was one such row and has since landed — §1.0/§1.1.)
