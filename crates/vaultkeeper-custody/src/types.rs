//! Values, configuration and public key types exchanged with custody backends.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// Secret bytes owned by their caller and erased when the value is dropped.
///
/// Debug output is redacted and this type deliberately has no text formatting
/// or serialization implementation. Callers must choose an explicit boundary
/// when exposing the bytes.
///
/// ```compile_fail
/// use vaultkeeper_custody::SecretValue;
/// let value = SecretValue::from("credential");
/// let _ = format!("{value}");
/// ```
///
/// ```compile_fail
/// use vaultkeeper_custody::SecretValue;
/// let value = SecretValue::from("credential");
/// let _ = serde_json::to_string(&value);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    /// Borrow the material without creating another owned copy.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretValue {
    /// Take ownership of the existing byte allocation and erase it on drop.
    fn from(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl From<Zeroizing<Vec<u8>>> for SecretValue {
    /// Transfer a buffer whose contents already require erasure, without copying it.
    fn from(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
}

impl From<&str> for SecretValue {
    /// Copy existing UTF-8 text into a byte value. The caller still owns the original text.
    fn from(text: &str) -> Self {
        Self::from(text.as_bytes().to_vec())
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// A signing suite, identified by its fully-specified JOSE `alg` value.
///
/// Each variant names exactly one algorithm *and* parameter set, so the JWS
/// `alg` header alone determines how a signature must be verified and which
/// SPKI key type it binds to (the RFC 9864 "fully-specified algorithms"
/// rule). The signature format is detached compact JWS with an unencoded
/// payload; custody's signing operation supplies its raw signature bytes.
///
/// Only post-quantum algorithms are supported. `ML-DSA-87` (FIPS 204,
/// security category 5) is the CNSA 2.0 signature parameter set. Classical
/// signatures (Ed25519, ECDSA, RSA) are deliberately absent: they are broken
/// by a cryptographically relevant quantum computer, and Vaultkeeper treats
/// them as already compromised.
///
/// The enum is `#[non_exhaustive]`: further post-quantum algorithms may be
/// added as new variants, so code matching on it outside this crate must
/// keep a wildcard arm. Mirrors the TypeScript `SigningAlgorithm`
/// (`packages/vaultkeeper/src/types.ts`).
///
/// @see https://csrc.nist.gov/pubs/fips/204/final (ML-DSA)
/// @see https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/ (ML-DSA for JOSE)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SigningAlgorithm {
    /// ML-DSA-87 (FIPS 204), JOSE `alg` `"ML-DSA-87"`.
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl SigningAlgorithm {
    /// Every algorithm this build supports, in preference order.
    pub const ALL: &'static [Self] = &[Self::MlDsa87];

    /// The fully-specified JOSE `alg` identifier for this algorithm.
    #[must_use]
    pub const fn jose_alg(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Look up a supported algorithm by its JOSE `alg` identifier. Returns
    /// `None` for anything unsupported, including every classical algorithm
    /// (`EdDSA`, `Ed25519`, `ES256`, `RS256`, ...).
    #[must_use]
    pub fn from_jose_alg(alg: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.jose_alg() == alg)
    }
}

impl std::fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.jose_alg())
    }
}

/// The public half of an enrolled signing key.
///
/// Mirrors the TypeScript `SigningPublicKey` (`packages/vaultkeeper/src/types.ts`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningPublicKey {
    /// SPKI (SubjectPublicKeyInfo) PEM encoding of the public key.
    pub public_key_pem: String,
    /// The JOSE algorithm this key signs with.
    pub algorithm: SigningAlgorithm,
    /// Stable key identifier: the base64url-encoded SHA-384 of the SPKI DER.
    /// Used as the JWS `kid` protected-header value so a verifier can select
    /// the key.
    pub kid: String,
}

/// Configuration for a single backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendConfig {
    /// Backend type identifier (e.g. `"keychain"`, `"file"`, `"1password"`).
    #[serde(rename = "type")]
    pub backend_type: String,
    /// Whether this backend is active.
    pub enabled: bool,
    /// Whether this backend is provided by an external plugin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<bool>,
    /// Filesystem path used by file-based backends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Backend-specific options.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<HashMap<String, String>>,
}
