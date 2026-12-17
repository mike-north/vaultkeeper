---
'vaultkeeper': patch
'@vaultkeeper/cli': patch
'@vaultkeeper/wasm': patch
---

New native file-backend signing identities are now stored at the signing-only `.sig` name. Secret deletion and storage can no longer remove or overwrite an identity whose enrollment succeeded during the same-name operation. Existing identities stored at `.enc` remain readable, and enrollment continues to refuse existing, unknown, or damaged entries there.

Releases older than this one can still publish a new identity at `.enc`, where the race remains. `vaultkeeper` before 0.10.0, `@vaultkeeper/cli` before 0.4.0 and `@vaultkeeper/wasm` before 0.6.0 cannot read identities stored at `.sig`.
