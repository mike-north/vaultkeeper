//! ML-DSA-87 (FIPS 204) key parsing and raw signature primitives.
//!
//! ML-DSA-87 is the CNSA 2.0 post-quantum signature parameter set and the
//! only signing algorithm Vaultkeeper supports. It replaced Ed25519, which a
//! cryptographically relevant quantum computer breaks.
//!
//! Key encodings match Node's `node:crypto` and `jose`:
//!
//! - Public keys are SPKI PEM (`id-ml-dsa-87`, OID 2.16.840.1.101.3.4.3.19)
//!   carrying the raw 2592-byte encoded verifying key.
//! - Private keys are PKCS#8 PEM in the RFC 9881 *seed-only* form (`[0]`
//!   32-byte seed), which is what `node:crypto` exports by default. Only the
//!   seed is ever persisted; the expanded key is re-derived on load.
//!
//! Signing uses the FIPS 204 deterministic variant with an empty context
//! string (the context JOSE uses for `ML-DSA-87`). Verification accepts any
//! valid signature, deterministic or hedged, so signatures made by Node's
//! hedged signer verify here and vice versa.
//!
//! @see https://csrc.nist.gov/pubs/fips/204/final (FIPS 204 ML-DSA)
//! @see https://www.rfc-editor.org/rfc/rfc9881 (ML-DSA in X.509 / PKCS#8)
//! @see https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/ (ML-DSA for JOSE)

use ml_dsa::signature::{Keypair as _, Signer as _};
use ml_dsa::{MlDsa87, Signature};
use pkcs8::der::pem::LineEnding;
use pkcs8::spki::{DecodePublicKey, EncodePublicKey};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use zeroize::Zeroizing;

use crate::errors::VaultError;
use crate::types::SigningAlgorithm;

/// An ML-DSA-87 signing (private) key.
pub type SigningKey = ml_dsa::SigningKey<MlDsa87>;

/// An ML-DSA-87 verifying (public) key.
pub type VerifyingKey = ml_dsa::VerifyingKey<MlDsa87>;

/// Length in bytes of an encoded ML-DSA-87 signature (FIPS 204 Table 2).
pub const SIGNATURE_LEN: usize = 4627;

/// Check the loaded ML-DSA key itself before signing, so a replaced backend
/// entry cannot be used under authority granted to the old key.
pub(crate) fn sign_for_identity(
    key: &SigningKey,
    kid: &str,
    algorithm: SigningAlgorithm,
    data: &[u8],
) -> Result<Vec<u8>, VaultError> {
    crate::backend::require_signing_suite(algorithm, &[SigningAlgorithm::MlDsa87])?;
    if kid_for_verifying_key(&verifying_key(key)) != kid {
        return Err(VaultError::AuthorizationDenied {
            message: "Signing was refused because the enrolled key does not match the authorized \
                      key. Confirm the current enrollment and obtain a new signing lease."
                .into(),
        });
    }
    Ok(sign(key, data))
}

/// Generate a fresh ML-DSA-87 signing key from 32 bytes of OS randomness.
///
/// # Errors
/// [`VaultError::Other`] if the OS random source fails.
pub fn generate_signing_key() -> Result<SigningKey, VaultError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut())
        .map_err(|e| VaultError::Other(format!("Failed to generate signing key: {e}")))?;
    Ok(SigningKey::from_seed(&(*seed).into()))
}

/// Parse an SPKI PEM ML-DSA-87 public key, matching `jose`'s
/// `importSPKI(pem, 'ML-DSA-87')`.
///
/// Rejects (with [`VaultError::InvalidKeyMaterial`]) a PEM containing a
/// private key *before* attempting any cryptographic parse, and separately
/// rejects any PEM that is not a well-formed SPKI ML-DSA-87 public key (a
/// classical key such as Ed25519 or RSA, another ML-DSA parameter set, or
/// garbage).
pub fn parse_public_key_pem(pem: &str) -> Result<VerifyingKey, VaultError> {
    if pem.contains("PRIVATE KEY") {
        return Err(VaultError::InvalidKeyMaterial {
            message: "A private key was supplied where an SPKI public key is required.".into(),
        });
    }
    VerifyingKey::from_public_key_pem(pem.trim()).map_err(|_| VaultError::InvalidKeyMaterial {
        message: "The supplied public key is not an SPKI PEM ML-DSA-87 public key.".into(),
    })
}

/// Parse a PKCS#8 PEM (seed-only) ML-DSA-87 private key, matching
/// `node:crypto`'s default `pkcs8` export.
pub fn parse_private_key_pem(pem: &str) -> Result<SigningKey, VaultError> {
    SigningKey::from_pkcs8_pem(pem.trim()).map_err(|_| VaultError::InvalidKeyMaterial {
        message: "The supplied private key is not a PKCS#8 PEM ML-DSA-87 private key.".into(),
    })
}

/// Encode `signing_key` as PKCS#8 PEM (seed-only form).
///
/// # Errors
/// [`VaultError::Other`] if encoding fails (not expected for a valid key).
pub fn private_key_to_pem(signing_key: &SigningKey) -> Result<Zeroizing<String>, VaultError> {
    signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| VaultError::Other(format!("Failed to encode signing key: {e}")))
}

/// Encode `verifying_key` as SPKI PEM.
///
/// # Errors
/// [`VaultError::Other`] if encoding fails (not expected for a valid key).
pub fn public_key_to_pem(verifying_key: &VerifyingKey) -> Result<String, VaultError> {
    verifying_key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| VaultError::Other(format!("Failed to encode signing public key: {e}")))
}

/// The verifying key that belongs to `signing_key`.
#[must_use]
pub fn verifying_key(signing_key: &SigningKey) -> VerifyingKey {
    signing_key.verifying_key()
}

/// Produce a raw ML-DSA-87 signature ([`SIGNATURE_LEN`] bytes) over
/// `message`, using the deterministic variant and an empty context.
#[must_use]
pub fn sign(signing_key: &SigningKey, message: &[u8]) -> Vec<u8> {
    let signature: Signature<MlDsa87> = signing_key.sign(message);
    signature.encode().to_vec()
}

/// Verify a raw ML-DSA-87 signature over `message` against `verifying_key`
/// with an empty context.
///
/// Returns `false`, never an error, for any structurally invalid signature
/// (wrong length or a malformed encoding) or one that fails verification.
#[must_use]
pub fn verify(verifying_key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_LEN {
        return false;
    }
    let Ok(signature) = Signature::<MlDsa87>::try_from(signature) else {
        return false;
    };
    verifying_key.verify_with_context(message, &[], &signature)
}

/// The stable key identifier used as a JWS `kid`: base64url (unpadded) of the
/// SHA-384 digest of the key's SPKI DER encoding (CNSA 2.0 hash strength).
#[must_use]
pub fn kid_for_verifying_key(verifying_key: &VerifyingKey) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha384};

    // Encoding a key we already hold cannot hit the decode-time failure modes
    // `DecodePublicKey` guards against.
    let der = verifying_key
        .to_public_key_der()
        .expect("encoding an in-memory VerifyingKey to SPKI DER cannot fail");
    let digest = Sha384::digest(der.as_bytes());
    Base64UrlUnpadded::encode_string(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PRIVATE_KEY_PEM: &str =
        include_str!("../../tests/fixtures/signing/ml-dsa-87-test-key.pkcs8.pem");
    const TEST_PUBLIC_KEY_PEM: &str =
        include_str!("../../tests/fixtures/signing/ml-dsa-87-test-key.spki.pem");

    /// An Ed25519 SPKI public key. Classical keys must be refused outright.
    const ED25519_SPKI_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n\
        -----END PUBLIC KEY-----\n";

    #[test]
    fn parses_valid_spki_public_key() {
        parse_public_key_pem(TEST_PUBLIC_KEY_PEM).expect("valid SPKI PEM must parse");
    }

    #[test]
    fn parses_node_exported_seed_only_pkcs8_private_key() {
        let signing_key = parse_private_key_pem(TEST_PRIVATE_KEY_PEM).unwrap();
        let expected = parse_public_key_pem(TEST_PUBLIC_KEY_PEM).unwrap();
        assert_eq!(verifying_key(&signing_key).encode(), expected.encode());
    }

    #[test]
    fn private_key_pem_round_trips_byte_for_byte_with_node() {
        let signing_key = parse_private_key_pem(TEST_PRIVATE_KEY_PEM).unwrap();
        assert_eq!(
            private_key_to_pem(&signing_key).unwrap().as_str(),
            TEST_PRIVATE_KEY_PEM
        );
        assert_eq!(
            public_key_to_pem(&verifying_key(&signing_key)).unwrap(),
            TEST_PUBLIC_KEY_PEM
        );
    }

    #[test]
    fn rejects_private_key_as_public_key() {
        let err = parse_public_key_pem(TEST_PRIVATE_KEY_PEM).unwrap_err();
        assert!(matches!(err, VaultError::InvalidKeyMaterial { .. }));
    }

    #[test]
    fn rejects_classical_ed25519_public_key() {
        let err = parse_public_key_pem(ED25519_SPKI_PEM).unwrap_err();
        assert!(matches!(err, VaultError::InvalidKeyMaterial { .. }));
    }

    #[test]
    fn rejects_garbage_public_key() {
        let err = parse_public_key_pem("not a pem at all").unwrap_err();
        assert!(matches!(err, VaultError::InvalidKeyMaterial { .. }));
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let signing_key = parse_private_key_pem(TEST_PRIVATE_KEY_PEM).unwrap();
        let verifying_key = parse_public_key_pem(TEST_PUBLIC_KEY_PEM).unwrap();
        let message = b"hello vaultkeeper";
        let signature = sign(&signing_key, message);
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert!(verify(&verifying_key, message, &signature));
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let signing_key = parse_private_key_pem(TEST_PRIVATE_KEY_PEM).unwrap();
        let verifying_key = parse_public_key_pem(TEST_PUBLIC_KEY_PEM).unwrap();
        let signature = sign(&signing_key, b"original message");
        assert!(!verify(&verifying_key, b"tampered message", &signature));
    }

    #[test]
    fn verify_rejects_wrong_length_signatures() {
        let verifying_key = parse_public_key_pem(TEST_PUBLIC_KEY_PEM).unwrap();
        assert!(!verify(&verifying_key, b"message", b"too-short"));
        assert!(!verify(&verifying_key, b"message", &[0u8; 64]));
        assert!(!verify(
            &verifying_key,
            b"message",
            &vec![0u8; SIGNATURE_LEN + 1]
        ));
    }

    #[test]
    fn verify_rejects_signature_from_a_different_key() {
        let signing_key = parse_private_key_pem(TEST_PRIVATE_KEY_PEM).unwrap();
        let message = b"hello vaultkeeper";
        let signature = sign(&signing_key, message);

        let other = SigningKey::from_seed(&[0x42; 32].into());
        assert!(!verify(&verifying_key(&other), message, &signature));
    }

    #[test]
    fn generated_keys_are_distinct_and_usable() {
        let a = generate_signing_key().unwrap();
        let b = generate_signing_key().unwrap();
        assert_ne!(verifying_key(&a).encode(), verifying_key(&b).encode());
        let signature = sign(&a, b"m");
        assert!(verify(&verifying_key(&a), b"m", &signature));
    }
}
