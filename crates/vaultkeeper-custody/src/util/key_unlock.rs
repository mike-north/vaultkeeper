//! Unlocking the key that opens a file store.
//!
//! A store key never rests next to the entries it protects in the clear. It is
//! wrapped under a key derived from a passphrase with Argon2id, and the wrapped
//! form is what lives on disk. A plain 32-byte key file is accepted only when
//! the host explicitly opts in for development.
//!
//! Wrapped key file (ASCII, one line, shared with the TypeScript library):
//!
//! `vkkey1:argon2id:<m_kib>:<t>:<p>:<salt>:<iv>:<ciphertext||tag>`
//!
//! Each binary field is base64. The wrapping key is
//! `Argon2id(passphrase, salt, m, t, p) -> 32 bytes`; the key is sealed with
//! AES-256-GCM, authenticating the header text as associated data so the
//! parameters cannot be altered without detection.

use std::fmt;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64ct::{Base64, Encoding};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use zeroize::Zeroizing;

use crate::errors::VaultError;

const PREFIX: &str = "vkkey1:argon2id:";
const KEY_BYTES: usize = 32;
const SALT_BYTES: usize = 16;
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// Largest memory cost (KiB) accepted from a key file, so a planted file cannot
/// demand unbounded memory.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_ITERATIONS: u32 = 8;
const MAX_LANES: u32 = 4;

/// Default Argon2id cost: 19 MiB, two passes, one lane (OWASP minimum profile).
const DEFAULT_MEMORY_KIB: u32 = 19 * 1024;
const DEFAULT_ITERATIONS: u32 = 2;

/// Unwrapped keys already derived by this process, so one command that reads a
/// key file many times (listing a store) runs Argon2id once. An entry is keyed
/// by a digest of the exact file bytes and the passphrase, so a changed file
/// or a different passphrase never hits. Holds a few keys, oldest dropped
/// first, and zeroes them when evicted. They live until evicted or the
/// process ends, so a long-lived host holds up to eight unwrapped keys.
type CachedKey = ([u8; 32], Zeroizing<Vec<u8>>);
static KEY_CACHE: Mutex<Vec<CachedKey>> = Mutex::new(Vec::new());
const KEY_CACHE_ENTRIES: usize = 8;

fn cache_id(file: &[u8], passphrase: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update((file.len() as u64).to_be_bytes());
    hasher.update(file);
    hasher.update(passphrase.as_bytes());
    hasher.finalize().into()
}

fn cache_get(id: &[u8; 32]) -> Option<Zeroizing<Vec<u8>>> {
    let cache = KEY_CACHE.lock().ok()?;
    cache
        .iter()
        .find(|(cached, _)| cached == id)
        .map(|(_, key)| key.clone())
}

fn cache_put(id: [u8; 32], key: &[u8]) {
    if let Ok(mut cache) = KEY_CACHE.lock() {
        cache.retain(|(cached, _)| *cached != id);
        if cache.len() >= KEY_CACHE_ENTRIES {
            cache.remove(0);
        }
        cache.push((id, Zeroizing::new(key.to_vec())));
    }
}

/// How the host opens a store key: an optional passphrase and whether a plain
/// key file may be used.
///
/// The default is locked: no passphrase and no plain keys.
#[derive(Clone)]
pub struct KeyUnlock {
    passphrase: Option<Zeroizing<String>>,
    allow_plain_key: bool,
    memory_kib: u32,
    iterations: u32,
}

impl Default for KeyUnlock {
    fn default() -> Self {
        Self::locked()
    }
}

impl fmt::Debug for KeyUnlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyUnlock")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_plain_key", &self.allow_plain_key)
            .finish_non_exhaustive()
    }
}

impl KeyUnlock {
    /// No passphrase and no plain keys: store keys cannot be opened or created.
    #[must_use]
    pub fn locked() -> Self {
        Self {
            passphrase: None,
            allow_plain_key: false,
            memory_kib: DEFAULT_MEMORY_KIB,
            iterations: DEFAULT_ITERATIONS,
        }
    }

    /// Unlock with `passphrase`. New keys are written wrapped under it.
    #[must_use]
    pub fn with_passphrase(passphrase: impl Into<String>) -> Self {
        Self {
            passphrase: Some(Zeroizing::new(passphrase.into())),
            ..Self::locked()
        }
    }

    /// Development only: read and write plain key files. Doctor reports this.
    #[must_use]
    pub fn development_plain_key() -> Self {
        Self {
            allow_plain_key: true,
            ..Self::locked()
        }
    }

    /// Also allow a plain key file (development only), keeping any passphrase.
    #[must_use]
    pub fn allowing_plain_key(mut self, allow: bool) -> Self {
        self.allow_plain_key = allow;
        self
    }

    /// Override the Argon2id cost used for newly wrapped keys.
    #[must_use]
    pub fn with_cost(mut self, memory_kib: u32, iterations: u32) -> Self {
        self.memory_kib = memory_kib.clamp(8, MAX_MEMORY_KIB);
        self.iterations = iterations.clamp(1, MAX_ITERATIONS);
        self
    }

    /// Whether a plain key file is permitted.
    #[must_use]
    pub fn allows_plain_key(&self) -> bool {
        self.allow_plain_key
    }

    /// Whether a passphrase is available.
    #[must_use]
    pub fn has_passphrase(&self) -> bool {
        self.passphrase.is_some()
    }
}

fn locked_error(message: impl Into<String>) -> VaultError {
    VaultError::BackendLocked {
        message: message.into(),
        interactive: false,
    }
}

/// Whether `bytes` is a wrapped key file.
pub(crate) fn is_wrapped(bytes: &[u8]) -> bool {
    bytes.starts_with(PREFIX.as_bytes())
}

fn derive(
    passphrase: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
) -> Result<Zeroizing<[u8; KEY_BYTES]>, VaultError> {
    let params = Params::new(memory_kib, iterations, lanes, Some(KEY_BYTES))
        .map_err(|err| VaultError::Other(format!("Invalid Argon2id parameters: {err}")))?;
    let mut out = Zeroizing::new([0u8; KEY_BYTES]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|err| VaultError::Other(format!("Argon2id derivation failed: {err}")))?;
    Ok(out)
}

/// Turn a key into the bytes written to a key file under `unlock`.
pub(crate) fn encode_key(
    unlock: &KeyUnlock,
    key: &[u8],
    path: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let Some(passphrase) = &unlock.passphrase else {
        if unlock.allow_plain_key {
            return Ok(Zeroizing::new(key.to_vec()));
        }
        return Err(locked_error(format!(
            "The store key at {path} must be protected by a passphrase. Set VAULTKEEPER_PASSPHRASE, \
             or set VAULTKEEPER_DEV_PLAIN_KEY=1 for development only"
        )));
    };
    let mut salt = [0u8; SALT_BYTES];
    let mut iv = [0u8; IV_BYTES];
    getrandom::fill(&mut salt)
        .and_then(|()| getrandom::fill(&mut iv))
        .map_err(|err| VaultError::Other(format!("Failed to generate key wrap salt: {err}")))?;
    let header = format!(
        "{PREFIX}{}:{}:1:{}",
        unlock.memory_kib,
        unlock.iterations,
        Base64::encode_string(&salt)
    );
    let wrapping = derive(passphrase, &salt, unlock.memory_kib, unlock.iterations, 1)?;
    let cipher = Aes256Gcm::new_from_slice(wrapping.as_ref())
        .map_err(|err| VaultError::Other(format!("Invalid wrapping key: {err}")))?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: key,
                aad: header.as_bytes(),
            },
        )
        .map_err(|err| VaultError::Other(format!("Key wrapping failed: {err}")))?;
    let line = format!(
        "{header}:{}:{}",
        Base64::encode_string(&iv),
        Base64::encode_string(&sealed)
    );
    Ok(Zeroizing::new(line.into_bytes()))
}

/// Recover a 32-byte key from the bytes of a key file.
pub(crate) fn decode_key(
    unlock: &KeyUnlock,
    bytes: &[u8],
    path: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    decode(unlock, bytes, path, true)
}

/// Open a key for a scoped operation without retaining a process-cache copy.
pub(crate) fn decode_key_uncached(
    unlock: &KeyUnlock,
    bytes: &[u8],
    path: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    decode(unlock, bytes, path, false)
}

/// Authenticate the key file before exposing the owned, zeroizing key buffer.
fn decode(
    unlock: &KeyUnlock,
    bytes: &[u8],
    path: &str,
    cache: bool,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let invalid = |detail: &str| VaultError::Decryption {
        message: format!("Invalid key material: {detail}"),
        path: path.to_string(),
    };
    if !is_wrapped(bytes) {
        if bytes.len() != KEY_BYTES {
            return Err(invalid("expected 32 bytes"));
        }
        if !unlock.allow_plain_key || unlock.passphrase.is_some() {
            return Err(locked_error(format!(
                "The store key at {path} is not protected by a passphrase and plain keys are \
                 refused. Re-create the store under a passphrase (a key that rested in plain \
                 form should be rotated), or set VAULTKEEPER_DEV_PLAIN_KEY=1 without a \
                 passphrase for development only"
            )));
        }
        return Ok(Zeroizing::new(bytes.to_vec()));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("not text"))?;
    let fields: Vec<&str> = text.trim_end().split(':').collect();
    let [_, _, m, t, p, salt, iv, sealed] = fields.as_slice() else {
        return Err(invalid("malformed wrapped key"));
    };
    let number = |value: &str, max: u32| -> Result<u32, VaultError> {
        Some(value)
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| invalid("Argon2id parameters out of range"))
    };
    let (m, t, p) = (
        number(m, MAX_MEMORY_KIB)?,
        number(t, MAX_ITERATIONS)?,
        number(p, MAX_LANES)?,
    );
    let decode = |value: &str| Base64::decode_vec(value).map_err(|_| invalid("bad base64"));
    let (salt, iv, sealed) = (decode(salt)?, decode(iv)?, decode(sealed)?);
    if salt.len() != SALT_BYTES || iv.len() != IV_BYTES || sealed.len() != KEY_BYTES + TAG_BYTES {
        return Err(invalid("wrapped key has the wrong field sizes"));
    }
    let Some(passphrase) = &unlock.passphrase else {
        return Err(locked_error(format!(
            "The store key at {path} is passphrase-protected. Set VAULTKEEPER_PASSPHRASE to unlock it"
        )));
    };
    let id = cache.then(|| cache_id(bytes, passphrase));
    if let Some(key) = id.as_ref().and_then(cache_get) {
        return Ok(key);
    }
    let header_len =
        PREFIX.len() + fields[2..5].iter().map(|f| f.len() + 1).sum::<usize>() + fields[5].len();
    let header = &text[..header_len];
    let wrapping =
        derive(passphrase, &salt, m, t, p).map_err(|_| invalid("unusable Argon2id parameters"))?;
    let cipher = Aes256Gcm::new_from_slice(wrapping.as_ref())
        .map_err(|err| VaultError::Other(format!("Invalid wrapping key: {err}")))?;
    let key = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &sealed,
                aad: header.as_bytes(),
            },
        )
        .map_err(|_| locked_error(format!("Wrong passphrase for the store key at {path}")))?;
    if let Some(id) = id {
        cache_put(id, &key);
    }
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap(passphrase: &str) -> KeyUnlock {
        KeyUnlock::with_passphrase(passphrase).with_cost(8, 1)
    }

    #[test]
    fn wrapped_key_round_trips_and_hides_the_key() {
        let key = [7u8; 32];
        let file = encode_key(&cheap("correct horse"), &key, "k").unwrap();
        assert!(is_wrapped(&file));
        assert!(!file.windows(32).any(|w| w == key));
        let out = decode_key(&cheap("correct horse"), &file, "k").unwrap();
        assert_eq!(out.as_slice(), key);
    }

    #[test]
    fn a_scoped_unlock_does_not_populate_the_process_cache() {
        let unlock = cheap("scoped migration");
        let file = encode_key(&unlock, &[9u8; 32], "k").unwrap();
        let id = cache_id(&file, "scoped migration");
        assert_eq!(
            decode_key_uncached(&unlock, &file, "k").unwrap().as_slice(),
            &[9; 32]
        );
        assert!(cache_get(&id).is_none());
    }

    #[test]
    fn a_cached_key_never_answers_for_another_passphrase_or_file() {
        let file = encode_key(&cheap("right"), &[1u8; 32], "k").unwrap();
        assert!(decode_key(&cheap("right"), &file, "k").is_ok());
        assert!(matches!(
            decode_key(&cheap("wrong"), &file, "k"),
            Err(VaultError::BackendLocked { .. })
        ));
        let mut changed = file.to_vec();
        let last = changed.len() - 6;
        changed[last] = if changed[last] == b'A' { b'B' } else { b'A' };
        assert!(decode_key(&cheap("right"), &changed, "k").is_err());
    }

    #[test]
    fn wrong_or_missing_passphrase_is_locked_not_malformed() {
        let file = encode_key(&cheap("right"), &[1u8; 32], "k").unwrap();
        for unlock in [cheap("wrong"), KeyUnlock::locked()] {
            assert!(matches!(
                decode_key(&unlock, &file, "k"),
                Err(VaultError::BackendLocked { .. })
            ));
        }
    }

    #[test]
    fn tampered_parameters_fail_authentication() {
        let file = encode_key(&cheap("p"), &[1u8; 32], "k").unwrap();
        let text = String::from_utf8(file.to_vec())
            .unwrap()
            .replacen(":8:1:1:", ":8:2:1:", 1);
        assert!(decode_key(&cheap("p"), text.as_bytes(), "k").is_err());
    }

    #[test]
    fn oversized_parameters_are_rejected_before_deriving() {
        let text = "vkkey1:argon2id:4294967295:1:1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAA:AA==";
        assert!(matches!(
            decode_key(&cheap("p"), text.as_bytes(), "k"),
            Err(VaultError::Decryption { .. })
        ));
    }

    #[test]
    fn plain_keys_are_refused_while_a_passphrase_is_set() {
        let unlock = KeyUnlock::with_passphrase("p").allowing_plain_key(true);
        assert!(matches!(
            decode_key(&unlock, &[3u8; 32], "k"),
            Err(VaultError::BackendLocked { .. })
        ));
    }

    #[test]
    fn plain_keys_need_the_development_opt_in() {
        let key = [3u8; 32];
        assert!(matches!(
            decode_key(&KeyUnlock::locked(), &key, "k"),
            Err(VaultError::BackendLocked { .. })
        ));
        assert!(matches!(
            encode_key(&KeyUnlock::locked(), &key, "k"),
            Err(VaultError::BackendLocked { .. })
        ));
        let dev = KeyUnlock::development_plain_key();
        assert_eq!(decode_key(&dev, &key, "k").unwrap().as_slice(), key);
        assert_eq!(encode_key(&dev, &key, "k").unwrap().as_slice(), key);
    }

    #[test]
    fn malformed_plain_length_stays_a_repairable_decryption_error() {
        assert!(matches!(
            decode_key(&KeyUnlock::development_plain_key(), &[0u8; 5], "k"),
            Err(VaultError::Decryption { .. })
        ));
    }
}

#[cfg(test)]
mod interop {
    use super::*;

    /// Wrapped by the TypeScript library: passphrase "interop", key 0x05*32.
    const FROM_TYPESCRIPT: &str = "vkkey1:argon2id:8:1:1:x1NXX+pE7yL1w/COF7ve7A==:gsZhPc8C68elUPJ+:QItqeYrWBVGLUZXKNsnBoWBlDGxh+S3ZwE0by6XSRzewmuKi75v2P5HGd0Fkw+WT";

    #[test]
    fn opens_a_key_wrapped_by_the_typescript_library() {
        let unlock = KeyUnlock::with_passphrase("interop");
        let key = decode_key(&unlock, FROM_TYPESCRIPT.as_bytes(), "k").unwrap();
        assert_eq!(key.as_slice(), [5u8; 32]);
    }
}
