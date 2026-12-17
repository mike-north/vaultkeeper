# File store entry names

A TLA+ model of how secret deletion, secret storage and signing enrollment
share the names `<id>.enc` and `<id>.sig` in one directory.

**Property:** an identity whose enrollment succeeded is never removed or
overwritten by deleting or storing a secret of the same name.

**Rule that gives it:** enrollment always publishes at `<id>.sig`. Secret
operations act only on `.enc` and `.sec`, so no timing lets them touch a new
identity. No lock is needed, which matters because the TypeScript library and
the WASM bridge cannot take an operating-system lock.

## Run

Needs Java 11 or later and `tla2tools.jar`.

```sh
java -cp tla2tools.jar tlc2.TLC -deadlock -config EntryNames_ok.cfg EntryNames.tla
```

## Results

| Configuration | What it models | Result |
|---|---|---|
| `ok` | every enrollment publishes at `.sig` | passes, 1,342 distinct states |
| `current` | enrollment takes a free `.enc` | violates `IdentityKept`: a second delete removes the new identity |
| `current_store` | the same, with a concurrent store | violates `IdentityKept`: the store overwrites it |
| `moveaside` | delete moves the file aside and puts identities back | violates `OneIdentity`: the name is free while the file is aside, so a second enrollment succeeds |
| `mixedversion` | an older release enrolls while a newer one deletes | violates `IdentityKept` |

## Limits

- Identities already at `.enc` stay there. Delete preserves them, and nothing
  publishes a new one at that name.
- A process running an older release can still publish at `.enc`
  (`mixedversion`).
- A new enrollment in the model withdraws only when another identity is at
  `.enc`. The code also withdraws for damaged bytes there, so the model lets
  more enrollments succeed than the code does.
- Cryptography, crashes and filesystem failures are not modeled.
