---
'@vaultkeeper/cli': minor
---

Add `vaultkeeper run --token <jwe> [--as VAR]`, which redeems a capability token and runs a command with the secret in the named environment variable (default `VAULTKEEPER_SECRET`), with full stdio and signal pass-through (#350). The existing `exec` command is unchanged.
