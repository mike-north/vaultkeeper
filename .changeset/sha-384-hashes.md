---
'vaultkeeper': minor
'@vaultkeeper/cli': minor
'@vaultkeeper/wasm': minor
---

**Breaking:** every hash vaultkeeper computes is now SHA-384 (CNSA 2.0). SHA-256 has been removed with no compatibility path.

- Executable identity is a 96-character SHA-384 hex digest: `hashExecutable`, `ExecutableTrustStatus.hash`, the trust (TOFU) manifest and the token `exe` claim. Hashes in an existing trust manifest no longer match, so approve your executables again: `vaultkeeper approve --script <path>` with the npm CLI, or `vaultkeeper approve --path <path>` with the native CLI.
- The YubiKey backend now derives its encryption key with HKDF-SHA-384 and writes format version `2`. A secret stored by an earlier version (format `1`) is refused with a `DecryptionError` that says to delete it and store it again.
- The CLI's token cache file names now use SHA-384, so existing cached tokens are ignored and re-fetched.
