---
'vaultkeeper': major
'@vaultkeeper/wasm': major
'@vaultkeeper/test-helpers': major
---

Signing backends must implement key-bound signing. TypeScript backends expose
`signingSuites()` and replace `signWithKey` with `signForKey(id, kid, algorithm, data)`,
returning a `SigningOutcome`. WASM host adapters provide signing callbacks through
`HostCustodyBackend.signing`. Test helper fault injection uses the `signForKey` operation name.

Rust backends implement the required `SigningBackend::sign_for_key` method and migrate
calls from `sign_with_key` and `sign_with_outcome` to it. Both languages check the
authorized fingerprint and suite on the same key instance used for signing. The keeper
governs TypeScript key enrollment and releases signatures only after verification and
audit acknowledgement. Required-presence signing needs evidence from the signing call.
Enrolling a duplicate file-backed signing key or exporting a missing one now reports
`AuthorizationDeniedError` through the keeper boundary.
