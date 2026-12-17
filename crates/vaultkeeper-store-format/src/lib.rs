//! File store entry format and the forward-only store migrator.
//!
//! This crate is `no_std` on purpose: it has no file, network or clock access,
//! so a migration is a pure function from a vault of still-encrypted entries
//! to a vault in the current format. Hosts (the native CLI, the WASM SDK) do
//! the file IO around it: load the whole vault, run [`migrate`], stage the
//! result in a sibling directory, swap it in atomically, and keep the old
//! directory as a backup until [`verify_vault`] has trial-decrypted every
//! entry.
//!
//! # Entry formats
//!
//! | Version | Envelope | Associated data |
//! |---------|----------|-----------------|
//! | 1 | `<iv>:<tag>:<ciphertext>` | none |
//! | 2 | `v2:<iv>:<tag>:<ciphertext>` | `vaultkeeper:file-entry:v2\0` + entry id |
//!
//! All fields are base64. Version 2 binds each entry to its id, so an entry
//! renamed or swapped on disk fails to authenticate under the id it is read as.
//!
//! # Migration
//!
//! Versions are integers and each step upgrades exactly one version (`N` to
//! `N + 1`). Steps that re-encrypt (1 to 2 does) take the store key from the
//! host and a random source; plaintext is zeroized, and the key stays the
//! caller's to clear.

#![no_std]

extern crate alloc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64ct::{Base64, Encoding};
use core::fmt;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The entry format version this crate writes.
pub const CURRENT_VERSION: u32 = 2;

const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const KEY_BYTES: usize = 32;
const V2_PREFIX: &str = "v2";
const V2_AAD_DOMAIN: &[u8] = b"vaultkeeper:file-entry:v2\0";

/// Why a format or migration operation failed. Messages never contain key
/// material or plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// The envelope text is not a well-formed entry.
    Malformed(String),
    /// The key is not 32 bytes.
    InvalidKey,
    /// Authentication failed: wrong key, wrong id, or altered entry.
    Authentication,
    /// The vault is newer than this crate understands.
    UnsupportedVersion(u32),
    /// The vault JSON could not be read or written.
    Vault(String),
    /// The random source failed, so no fresh IV could be drawn.
    Random,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed entry: {why}"),
            Self::InvalidKey => f.write_str("the store key must be 32 bytes"),
            Self::Authentication => {
                f.write_str("entry failed authentication (wrong key, wrong id, or altered)")
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported store format version {v}"),
            Self::Vault(why) => write!(f, "vault: {why}"),
            Self::Random => f.write_str("no random source"),
        }
    }
}

/// A parsed entry envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    version: u32,
    iv: [u8; IV_BYTES],
    /// Ciphertext followed by the 16-byte tag, as `aes-gcm` expects.
    sealed: Vec<u8>,
}

impl Envelope {
    /// Parse the text of an entry. Accepts version 1 (three fields) and
    /// version 2 (`v2:` then three fields).
    ///
    /// # Errors
    ///
    /// [`FormatError::Malformed`] when the text is not an envelope and
    /// [`FormatError::UnsupportedVersion`] for an unknown version prefix.
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        let bad = |why: &str| FormatError::Malformed(why.to_string());
        let mut parts = text.split(':');
        let first = parts.next().ok_or_else(|| bad("empty"))?;
        let (version, iv) = if first == V2_PREFIX {
            (2, parts.next().ok_or_else(|| bad("missing iv"))?)
        } else {
            if parts.clone().count() == 3
                && let Some(version) = first.strip_prefix('v')
                && !version.is_empty()
                && version.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(FormatError::UnsupportedVersion(
                    version.parse::<u32>().unwrap_or(u32::MAX),
                ));
            }
            (1, first)
        };
        let (Some(tag), Some(ciphertext), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad("expected iv:tag:ciphertext"));
        };
        let iv: [u8; IV_BYTES] = Base64::decode_vec(iv)
            .map_err(|_| bad("iv is not base64"))?
            .try_into()
            .map_err(|_| bad("AES-GCM IV must be 12 bytes"))?;
        let tag = Base64::decode_vec(tag).map_err(|_| bad("tag is not base64"))?;
        if tag.len() != TAG_BYTES {
            return Err(bad("AES-GCM auth tag must be 16 bytes"));
        }
        let mut sealed =
            Base64::decode_vec(ciphertext).map_err(|_| bad("ciphertext is not base64"))?;
        sealed.extend_from_slice(&tag);
        Ok(Self {
            version,
            iv,
            sealed,
        })
    }

    /// The format version of this entry.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Authenticate and decrypt under `key`. Version 2 entries must be given
    /// the id they are stored under; version 1 entries ignore it.
    ///
    /// # Errors
    ///
    /// [`FormatError::InvalidKey`] or [`FormatError::Authentication`].
    pub fn decrypt(&self, key: &[u8], id: &str) -> Result<Zeroizing<Vec<u8>>, FormatError> {
        let cipher = cipher(key)?;
        let aad = if self.version >= 2 {
            aad_v2(id)
        } else {
            Vec::new()
        };
        cipher
            .decrypt(
                Nonce::from_slice(&self.iv),
                Payload {
                    msg: &self.sealed,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| FormatError::Authentication)
    }
}

fn cipher(key: &[u8]) -> Result<Aes256Gcm, FormatError> {
    if key.len() != KEY_BYTES {
        return Err(FormatError::InvalidKey);
    }
    Aes256Gcm::new_from_slice(key).map_err(|_| FormatError::InvalidKey)
}

fn aad_v2(id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(V2_AAD_DOMAIN.len() + id.len());
    aad.extend_from_slice(V2_AAD_DOMAIN);
    aad.extend_from_slice(id.as_bytes());
    aad
}

/// Seal `plaintext` as a current-version entry bound to `id`, using the
/// caller-supplied random `iv`.
///
/// # Errors
///
/// [`FormatError::InvalidKey`] when `key` is not 32 bytes.
pub fn encrypt_entry(
    key: &[u8],
    id: &str,
    plaintext: &[u8],
    iv: [u8; IV_BYTES],
) -> Result<String, FormatError> {
    let sealed = cipher(key)?
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad: &aad_v2(id),
            },
        )
        .map_err(|_| FormatError::Authentication)?;
    let (ciphertext, tag) = sealed.split_at(sealed.len() - TAG_BYTES);
    Ok(format!(
        "{V2_PREFIX}:{}:{}:{}",
        Base64::encode_string(&iv),
        Base64::encode_string(tag),
        Base64::encode_string(ciphertext),
    ))
}

/// Trial-decrypt one entry and discard the result. Succeeds only when the
/// entry authenticates under `key` and `id`; the plaintext is never returned.
///
/// # Errors
///
/// Any [`FormatError`] from parsing or authentication, or an entry that is
/// not in the current format.
pub fn verify_entry(key: &[u8], id: &str, envelope: &str) -> Result<(), FormatError> {
    let parsed = Envelope::parse(envelope)?;
    if parsed.version() != CURRENT_VERSION {
        return Err(FormatError::Malformed(
            "entry is not in the current format".to_string(),
        ));
    }
    parsed.decrypt(key, id).map(drop)
}

/// Authenticate a candidate for file-store recovery without drawing an IV.
/// A marked store only trusts ciphertext already bound to its current id.
///
/// # Errors
/// Refuse unknown versions and older entries in a marked store rather than
/// treating them as damaged records that a backup could replace.
pub fn authenticates_for_recovery(
    key: &[u8],
    id: &str,
    envelope: &str,
    marked: bool,
) -> Result<bool, FormatError> {
    let entry = match Envelope::parse(envelope) {
        Ok(entry) => entry,
        Err(FormatError::Malformed(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    if marked && entry.version() < CURRENT_VERSION {
        return Err(older_in_marked_store());
    }
    match entry.decrypt(key, id) {
        Ok(_) => Ok(true),
        Err(FormatError::Authentication) => Ok(false),
        Err(error) => Err(error),
    }
}

/// One stored secret: its id and its still-encrypted envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntry {
    /// The secret's id.
    pub id: String,
    /// The envelope text as stored.
    pub envelope: String,
}

/// A whole file store's entries and format version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    /// The format version every entry is in.
    pub version: u32,
    /// The entries.
    pub entries: Vec<VaultEntry>,
}

/// A marked store only admits entries already bound to their filenames.
/// Inspect envelopes before migration can re-encrypt any unbound entry.
///
/// # Errors
/// Returns a format error for unreadable envelopes or any older entry.
pub fn require_current_entries(vault: &Vault) -> Result<(), FormatError> {
    for entry in &vault.entries {
        if Envelope::parse(&entry.envelope)?.version() < CURRENT_VERSION {
            return Err(older_in_marked_store());
        }
    }
    Ok(())
}

/// A marked store cannot safely associate unbound ciphertext with its filename.
fn older_in_marked_store() -> FormatError {
    FormatError::Vault(
        "This store was already migrated. Restore entries in the current format from a trusted backup".into(),
    )
}

/// Trial-decrypt every entry of `vault_json` under `key` with its id and
/// require the vault to be at [`CURRENT_VERSION`], returning nothing.
///
/// # Errors
///
/// The first failing entry's error, or a vault or version error.
pub fn verify_vault(key: &[u8], vault_json: &str) -> Result<(), FormatError> {
    let vault: Vault =
        serde_json::from_str(vault_json).map_err(|e| FormatError::Vault(e.to_string()))?;
    if vault.version != CURRENT_VERSION {
        return Err(FormatError::UnsupportedVersion(vault.version));
    }
    for entry in &vault.entries {
        let envelope = Envelope::parse(&entry.envelope)?;
        if envelope.version() != CURRENT_VERSION {
            return Err(FormatError::Malformed(
                "entry is not in the current format".to_string(),
            ));
        }
        envelope.decrypt(key, &entry.id).map(drop)?;
    }
    Ok(())
}

/// Upgrade `vault_json` to [`CURRENT_VERSION`], one version at a time.
///
/// `key` is the store key; `random` fills a buffer with fresh random bytes and
/// returns whether it could (the crate has no randomness of its own). Every step re-encrypts only after
/// the old entry authenticated, so a wrong key fails before anything changes.
///
/// # Errors
///
/// [`FormatError::UnsupportedVersion`] for a vault newer than this crate or
/// older than version 1, or any entry error.
pub fn migrate(
    key: &[u8],
    vault_json: &str,
    random: &mut dyn FnMut(&mut [u8]) -> bool,
) -> Result<String, FormatError> {
    let mut vault: Vault =
        serde_json::from_str(vault_json).map_err(|e| FormatError::Vault(e.to_string()))?;
    if vault.version == 0 || vault.version > CURRENT_VERSION {
        return Err(FormatError::UnsupportedVersion(vault.version));
    }
    if vault.version == CURRENT_VERSION {
        // Nothing to upgrade, but never report success for entries that do
        // not authenticate.
        for entry in &vault.entries {
            Envelope::parse(&entry.envelope)?
                .decrypt(key, &entry.id)
                .map(drop)?;
        }
    }
    while vault.version < CURRENT_VERSION {
        vault = match vault.version {
            1 => step_1_to_2(key, vault, random)?,
            other => return Err(FormatError::UnsupportedVersion(other)),
        };
    }
    serde_json::to_string(&vault).map_err(|e| FormatError::Vault(e.to_string()))
}

/// Version 1 to 2: bind every entry to its id.
fn step_1_to_2(
    key: &[u8],
    vault: Vault,
    random: &mut dyn FnMut(&mut [u8]) -> bool,
) -> Result<Vault, FormatError> {
    let mut entries = Vec::with_capacity(vault.entries.len());
    for entry in vault.entries {
        let envelope = Envelope::parse(&entry.envelope)?;
        let envelope = if envelope.version() == 1 {
            let plaintext = envelope.decrypt(key, &entry.id)?;
            let mut iv = [0u8; IV_BYTES];
            if !random(&mut iv) {
                return Err(FormatError::Random);
            }
            encrypt_entry(key, &entry.id, &plaintext, iv)?
        } else {
            // Already current (an interrupted earlier run): prove it, keep it.
            envelope.decrypt(key, &entry.id).map(drop)?;
            entry.envelope
        };
        entries.push(VaultEntry {
            id: entry.id,
            envelope,
        });
    }
    Ok(Vault {
        version: 2,
        entries,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::vec;

    const KEY: [u8; 32] = [7; 32];

    fn v1(id_unused: &str, plaintext: &str, iv: [u8; 12]) -> String {
        let _ = id_unused;
        let sealed = cipher(&KEY)
            .unwrap()
            .encrypt(Nonce::from_slice(&iv), plaintext.as_bytes())
            .unwrap();
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        format!(
            "{}:{}:{}",
            Base64::encode_string(&iv),
            Base64::encode_string(tag),
            Base64::encode_string(ct)
        )
    }

    fn counter() -> impl FnMut(&mut [u8]) -> bool {
        let mut n = 0u8;
        move |buf: &mut [u8]| {
            n = n.wrapping_add(1);
            buf.fill(n);
            true
        }
    }

    #[test]
    fn v2_round_trips_and_binds_the_id() {
        let envelope = encrypt_entry(&KEY, "alpha", b"secret", [1; 12]).unwrap();
        assert!(envelope.starts_with("v2:"));
        assert_eq!(
            &**Envelope::parse(&envelope)
                .unwrap()
                .decrypt(&KEY, "alpha")
                .unwrap(),
            b"secret"
        );
        assert_eq!(
            Envelope::parse(&envelope).unwrap().decrypt(&KEY, "beta"),
            Err(FormatError::Authentication)
        );
        assert_eq!(verify_entry(&KEY, "alpha", &envelope), Ok(()));
        assert!(verify_entry(&KEY, "beta", &envelope).is_err());
    }

    #[test]
    fn v1_still_parses_and_ignores_the_id() {
        let envelope = v1("x", "legacy", [2; 12]);
        let parsed = Envelope::parse(&envelope).unwrap();
        assert_eq!(parsed.version(), 1);
        assert_eq!(&**parsed.decrypt(&KEY, "anything").unwrap(), b"legacy");
    }

    #[test]
    fn migrates_v1_to_v2_and_verifies() {
        let vault = Vault {
            version: 1,
            entries: vec![
                VaultEntry {
                    id: "a".into(),
                    envelope: v1("a", "one", [3; 12]),
                },
                VaultEntry {
                    id: "b".into(),
                    envelope: v1("b", "two", [4; 12]),
                },
            ],
        };
        let json = serde_json::to_string(&vault).unwrap();
        let out = migrate(&KEY, &json, &mut counter()).unwrap();
        assert_eq!(verify_vault(&KEY, &out), Ok(()));
        let migrated: Vault = serde_json::from_str(&out).unwrap();
        assert_eq!(migrated.version, 2);
        assert!(
            migrated
                .entries
                .iter()
                .all(|e| e.envelope.starts_with("v2:"))
        );
        // Re-running on a migrated vault is a no-op that still authenticates.
        assert_eq!(migrate(&KEY, &out, &mut counter()).unwrap(), out);
    }

    #[test]
    fn wrong_key_fails_before_any_output() {
        let vault = Vault {
            version: 1,
            entries: vec![VaultEntry {
                id: "a".into(),
                envelope: v1("a", "one", [3; 12]),
            }],
        };
        let json = serde_json::to_string(&vault).unwrap();
        assert_eq!(
            migrate(&[9; 32], &json, &mut counter()),
            Err(FormatError::Authentication)
        );
    }

    #[test]
    fn rejects_newer_and_zero_versions() {
        for version in [0u32, 3] {
            let json = format!(r#"{{"version":{version},"entries":[]}}"#);
            assert_eq!(
                migrate(&KEY, &json, &mut counter()),
                Err(FormatError::UnsupportedVersion(version))
            );
        }
    }

    #[test]
    fn verify_vault_rejects_swapped_ids_and_old_entries() {
        let a = encrypt_entry(&KEY, "a", b"1", [1; 12]).unwrap();
        let swapped = Vault {
            version: 2,
            entries: vec![VaultEntry {
                id: "b".into(),
                envelope: a,
            }],
        };
        assert!(verify_vault(&KEY, &serde_json::to_string(&swapped).unwrap()).is_err());
        let old = Vault {
            version: 2,
            entries: vec![VaultEntry {
                id: "a".into(),
                envelope: v1("a", "x", [5; 12]),
            }],
        };
        assert!(verify_vault(&KEY, &serde_json::to_string(&old).unwrap()).is_err());
    }

    #[test]
    fn verify_entry_refuses_the_older_format() {
        let envelope = v1("x", "legacy", [2; 12]);
        assert!(verify_entry(&KEY, "x", &envelope).is_err());
    }

    #[test]
    fn a_current_vault_is_still_authenticated_by_migrate() {
        let good = encrypt_entry(&KEY, "a", b"one", [1; 12]).unwrap();
        let vault = Vault {
            version: 2,
            entries: vec![VaultEntry {
                id: "b".into(),
                envelope: good,
            }],
        };
        let json = serde_json::to_string(&vault).unwrap();
        assert_eq!(
            migrate(&KEY, &json, &mut counter()),
            Err(FormatError::Authentication)
        );
    }

    #[test]
    fn a_failing_random_source_stops_the_migration() {
        let vault = Vault {
            version: 1,
            entries: vec![VaultEntry {
                id: "a".into(),
                envelope: v1("a", "one", [3; 12]),
            }],
        };
        let json = serde_json::to_string(&vault).unwrap();
        assert_eq!(
            migrate(&KEY, &json, &mut |_: &mut [u8]| false),
            Err(FormatError::Random)
        );
    }
}
