//! The unversioned at-rest envelope shared by file secrets, signing keys,
//! and persisted key state. Its three fields match the TypeScript codec:
//! standard padded base64 for the IV, authentication tag, and ciphertext
//! in that order, separated by colons.

use aes_gcm::aead::Aead;
use aes_gcm::aes::cipher::InvalidLength;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64ct::{Base64, Encoding};

const GCM_IV_BYTES: usize = 12;
const GCM_TAG_BYTES: usize = 16;

#[derive(Debug, thiserror::Error)]
pub(crate) enum EnvelopeError {
    #[error("Invalid key: {0}")]
    InvalidKey(InvalidLength),
    #[error("Failed to generate IV: {0}")]
    RandomIv(getrandom::Error),
    #[error("Encryption failed: {0}")]
    Encryption(aes_gcm::Error),
    #[error("Invalid encrypted file format: expected iv:authTag:ciphertext")]
    InvalidFormat,
    #[error("Invalid IV base64: {0}")]
    InvalidIvBase64(base64ct::Error),
    #[error("AES-GCM IV must be {GCM_IV_BYTES} bytes, got {0}")]
    InvalidIvLength(usize),
    #[error("Invalid auth tag base64: {0}")]
    InvalidTagBase64(base64ct::Error),
    #[error("AES-GCM auth tag must be {GCM_TAG_BYTES} bytes, got {0}")]
    InvalidTagLength(usize),
    #[error("Invalid ciphertext base64: {0}")]
    InvalidCiphertextBase64(base64ct::Error),
    #[error("Decryption failed: {0}")]
    Decryption(aes_gcm::Error),
}

pub(crate) fn encrypt(key: &[u8], plaintext: &[u8]) -> Result<String, EnvelopeError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(EnvelopeError::InvalidKey)?;
    let mut iv = [0u8; GCM_IV_BYTES];
    getrandom::fill(&mut iv).map_err(EnvelopeError::RandomIv)?;

    let ciphertext_with_tag = cipher
        .encrypt(Nonce::from_slice(&iv), plaintext)
        .map_err(EnvelopeError::Encryption)?;

    // The persistent format stores the tag before the ciphertext.
    let (ciphertext, tag) = ciphertext_with_tag.split_at(ciphertext_with_tag.len() - GCM_TAG_BYTES);
    Ok(format!(
        "{}:{}:{}",
        Base64::encode_string(&iv),
        Base64::encode_string(tag),
        Base64::encode_string(ciphertext),
    ))
}

/// Return authenticated bytes so the caller can choose how to interpret and
/// clear the plaintext.
pub(crate) fn decrypt(key: &[u8], encoded: &str) -> Result<Vec<u8>, EnvelopeError> {
    let mut fields = encoded.split(':');
    let (Some(iv), Some(tag), Some(ciphertext), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(EnvelopeError::InvalidFormat);
    };

    let iv = Base64::decode_vec(iv).map_err(EnvelopeError::InvalidIvBase64)?;
    if iv.len() != GCM_IV_BYTES {
        return Err(EnvelopeError::InvalidIvLength(iv.len()));
    }
    let tag = Base64::decode_vec(tag).map_err(EnvelopeError::InvalidTagBase64)?;
    if tag.len() != GCM_TAG_BYTES {
        return Err(EnvelopeError::InvalidTagLength(tag.len()));
    }
    let mut ciphertext =
        Base64::decode_vec(ciphertext).map_err(EnvelopeError::InvalidCiphertextBase64)?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(EnvelopeError::InvalidKey)?;
    ciphertext.extend_from_slice(&tag);
    cipher
        .decrypt(Nonce::from_slice(&iv), ciphertext.as_slice())
        .map_err(EnvelopeError::Decryption)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let encrypted = encrypt(&key, b"hello secret").unwrap();
        let decrypted = decrypt(&key, &encrypted).unwrap();
        assert_eq!(decrypted, b"hello secret");
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let mut key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        getrandom::fill(&mut key1).unwrap();
        getrandom::fill(&mut key2).unwrap();
        let encrypted = encrypt(&key1, b"secret").unwrap();
        assert!(decrypt(&key2, &encrypted).is_err());
    }

    #[test]
    fn decrypt_invalid_format_fails() {
        let key = [0u8; 32];
        for encoded in ["not:enough", "single", "one:two:three:four"] {
            assert!(matches!(
                decrypt(&key, encoded),
                Err(EnvelopeError::InvalidFormat)
            ));
        }
    }

    #[test]
    fn decrypt_rejects_wrong_iv_length() {
        let key = [0u8; 32];
        // IV too short (base64 of 4 bytes instead of 12)
        let short_iv = Base64::encode_string(&[0u8; 4]);
        let tag = Base64::encode_string(&[0u8; 16]);
        let ct = Base64::encode_string(b"data");
        let encoded = format!("{short_iv}:{tag}:{ct}");
        let err = decrypt(&key, &encoded).unwrap_err();
        assert!(err.to_string().contains("IV must be"));
    }

    #[test]
    fn decrypt_rejects_wrong_tag_length() {
        let key = [0u8; 32];
        // Tag too short (8 bytes instead of 16)
        let iv = Base64::encode_string(&[0u8; GCM_IV_BYTES]);
        let short_tag = Base64::encode_string(&[0u8; 8]);
        let ct = Base64::encode_string(b"data");
        let encoded = format!("{iv}:{short_tag}:{ct}");
        let err = decrypt(&key, &encoded).unwrap_err();
        assert!(err.to_string().contains("auth tag must be 16 bytes"));
    }
}
