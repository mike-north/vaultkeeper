---
'vaultkeeper': minor
'@vaultkeeper/cli': minor
'@vaultkeeper/test-helpers': minor
'@vaultkeeper/cli-test-helpers': minor
'@vaultkeeper/wasm': minor
---

**Breaking:** signing is now post-quantum only. Signing keys and signatures use ML-DSA-87 (FIPS 204, the CNSA 2.0 signature parameter set). Ed25519 has been removed with no compatibility path.

- `SigningAlgorithm` is now `'ML-DSA-87'` (was `'EdDSA'`). The JWS `alg` header is `ML-DSA-87`. `verify()` returns `false` for any classical algorithm, including `EdDSA`.
- The CLI's `key create --type` value is now `ml-dsa-87` (was `ed25519`).
- A signing key's `kid` is now base64url(SHA-384(SPKI DER)), 64 characters (was SHA-256).
- Signing keys created by earlier versions are Ed25519. They are refused with `InvalidKeyMaterialError`. Delete them, create new keys, and redistribute the new public keys to verifiers.
- All packages now require Node.js 24.7 or newer, which provides ML-DSA in `node:crypto` and WebCrypto.
- The minimum supported TypeScript version for consumers is now 5.6.3 (was 5.0.4), the oldest version `@types/node` 24 supports.
- `@vaultkeeper/test-helpers` now requires `vaultkeeper` >=0.9.0 (the first ML-DSA release), and `vaultkeeper` requires `jose` ^6.1.0, the first release with ML-DSA support.
