//! Encrypted persistence for `FileBackend`'s [`SigningBackend`](super::SigningBackend)
//! signing-key private material (issue #289).
//!
//! Signing private keys are a distinct resource from stored secrets — they
//! must never flow through [`super::SecretBackend::store`]/`retrieve`, never
//! land in `keys.enc` (the vault key-state envelope; see
//! `crate::keys::storage`), and never appear in a token's claims. Each
//! ML-DSA-87 private key (its PKCS#8 seed-only PEM) is instead sealed as its own AES-256-GCM envelope
//! under a `signing/` subdirectory of the host's config directory — a
//! separate namespace from both the `file/` secret-storage directory and
//! `keys.enc`.
//!
//! The seal key is HKDF-SHA384 derived from the same `.keys.wrap` material
//! [`crate::keys::storage`] uses to wrap vault key state, but under a
//! distinct HKDF `info` label ([`HKDF_INFO`]) — a separate cryptographic
//! namespace, not merely a separate directory. This is what lets a signing
//! key and a stored secret share the same caller-facing `id` without any
//! collision: they are sealed under unrelated keys and use distinct filenames
//! even if the configured secret directory resolves to `signing/`.
//! New signing identities always use `<hex id>.sig`; `<hex id>.enc` remains a
//! read-only legacy location whose ownership must be classified conservatively.
//!
//! Mirrors [`super::file::FileBackend`]'s `aes-gcm` + `base64ct` envelope
//! discipline exactly: `iv:authTag:ciphertext` (each part base64). Enrollment
//! uses atomic no-replace publication via [`HostPlatform::write_file_if_absent`]. Kept
//! self-contained (its own `encrypt_gcm`/`decrypt_gcm`, mirroring
//! `crate::keys::storage`'s documented rationale) rather than reaching into
//! `file.rs`'s private helpers, which keeps this module's on-disk contract
//! independently reviewable.

use std::path::{Path, PathBuf};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64ct::{Base64, Encoding};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

use super::file::{authenticates_secret_envelope, hex_encode};
use crate::backend::HostPlatform;
use crate::errors::VaultError;
use crate::keys::storage::KEY_WRAP_FILE;
use crate::signing::ml_dsa::{self, SigningKey};
use crate::types::{SigningAlgorithm, SigningPublicKey};
use crate::util::key_unlock::decode_key;
use crate::util::persistent_key::{
    FileStoreSecrets, Links, Publication, RECORD_MAX_BYTES, SealedDir, SealedRecords,
    open_key_for_write_unless_sealed, read_if_present, read_if_present_with, read_key,
};

/// Subdirectory (of the host config dir) holding sealed signing-key private
/// material. Distinct from `file/` (secrets) and `keys.enc`/`.keys.wrap`
/// (vault key state).
const SIGNING_DIR: &str = "signing";
const GCM_IV_BYTES: usize = 12;
const GCM_KEY_BYTES: usize = 32;
const GCM_TAG_BYTES: usize = 16;
/// Established signing filename suffix retained only for identities enrolled
/// by earlier releases. New identities never publish into the secret name.
const LEGACY_SIGNING_SUFFIX: &str = ".enc";
/// Signing-only suffix used for every newly enrolled identity.
const SIGNING_ONLY_SUFFIX: &str = ".sig";

/// Distinct HKDF namespace label for the signing-key seal key. Any other
/// purpose that in the future also derives a key from `.keys.wrap` must use
/// a different label — this is what guarantees a signing key and a secret
/// (or any other derived-key consumer) sharing the same caller-facing `id`
/// never collide, since they are sealed under cryptographically unrelated
/// keys, not merely different directories.
const HKDF_INFO: &[u8] = b"vaultkeeper-core/backend/file/signing-key/v2";

/// HKDF label of the pre-ML-DSA seal key (HKDF-SHA256), which sealed the
/// classical Ed25519 signing keys of earlier versions. Used only by
/// [`is_legacy_envelope`] to recognise such an entry and refuse it with
/// replacement guidance. Nothing is ever sealed or signed under it.
const LEGACY_HKDF_INFO_V1: &[u8] = b"vaultkeeper-core/backend/file/signing-key/v1";

/// The reserved directory containing signing identities. Legacy `.enc`
/// entries remain readable, while every new identity is published at `.sig`.
pub(super) fn signing_dir(host: &dyn HostPlatform) -> PathBuf {
    host.config_dir().join(SIGNING_DIR)
}

fn signing_key_path(host: &dyn HostPlatform, id: &str) -> PathBuf {
    let safe_id = hex_encode(id.as_bytes());
    signing_dir(host).join(format!("{safe_id}{LEGACY_SIGNING_SUFFIX}"))
}

fn signing_only_key_path(host: &dyn HostPlatform, id: &str) -> PathBuf {
    let safe_id = hex_encode(id.as_bytes());
    signing_dir(host).join(format!("{safe_id}{SIGNING_ONLY_SUFFIX}"))
}

// ---------------------------------------------------------------------------
// AES-256-GCM envelope (iv:authTag:ciphertext, base64) — mirrors
// `backend::file`'s envelope byte-for-byte.
// ---------------------------------------------------------------------------

fn encrypt_gcm(key: &[u8], plaintext: &str) -> Result<String, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Other(format!("Invalid signing seal key: {e}")))?;

    let mut iv = [0u8; GCM_IV_BYTES];
    getrandom::fill(&mut iv)
        .map_err(|e| VaultError::Other(format!("Failed to generate IV: {e}")))?;
    let nonce = Nonce::from_slice(&iv);

    let ciphertext_with_tag = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| VaultError::Other(format!("Encryption failed: {e}")))?;

    let tag_start = ciphertext_with_tag.len() - GCM_TAG_BYTES;
    let ciphertext = &ciphertext_with_tag[..tag_start];
    let auth_tag = &ciphertext_with_tag[tag_start..];

    Ok(format!(
        "{}:{}:{}",
        Base64::encode_string(&iv),
        Base64::encode_string(auth_tag),
        Base64::encode_string(ciphertext),
    ))
}

fn decrypt_gcm(key: &[u8], encoded: &str) -> Result<Zeroizing<String>, VaultError> {
    let parts: Vec<&str> = encoded.split(':').collect();
    if parts.len() != 3 {
        return Err(VaultError::Other(
            "Invalid encrypted signing-key file format: expected iv:authTag:ciphertext".to_string(),
        ));
    }

    let iv = Base64::decode_vec(parts[0])
        .map_err(|e| VaultError::Other(format!("Invalid IV base64: {e}")))?;
    if iv.len() != GCM_IV_BYTES {
        return Err(VaultError::Other(format!(
            "AES-GCM IV must be {GCM_IV_BYTES} bytes, got {}",
            iv.len()
        )));
    }
    let auth_tag = Base64::decode_vec(parts[1])
        .map_err(|e| VaultError::Other(format!("Invalid auth tag base64: {e}")))?;
    if auth_tag.len() != GCM_TAG_BYTES {
        return Err(VaultError::Other(format!(
            "AES-GCM auth tag must be {GCM_TAG_BYTES} bytes, got {}",
            auth_tag.len()
        )));
    }
    let ciphertext = Base64::decode_vec(parts[2])
        .map_err(|e| VaultError::Other(format!("Invalid ciphertext base64: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Other(format!("Invalid signing seal key: {e}")))?;
    let nonce = Nonce::from_slice(&iv);

    let mut combined = ciphertext;
    combined.extend_from_slice(&auth_tag);

    let mut plaintext = cipher
        .decrypt(nonce, combined.as_slice())
        .map_err(|e| VaultError::Other(format!("Decryption failed: {e}")))?;

    match String::from_utf8(plaintext) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            // The decrypted bytes are private key material (or, on a
            // corrupt/tampered envelope, whatever GCM happened to decrypt to
            // — still sensitive enough to treat the same way) even though
            // they failed UTF-8 validation. `FromUtf8Error` owns those bytes;
            // recover and zeroize them before the error is dropped rather
            // than leaving them to a plain `Vec<u8>` drop.
            let message = format!("Decrypted data is not valid UTF-8: {}", e.utf8_error());
            plaintext = e.into_bytes();
            plaintext.zeroize();
            Err(VaultError::Other(message))
        }
    }
}

/// Derive the seal key (HKDF-SHA384) within the signing-only HKDF namespace.
fn derive_signing_seal_key(wrap_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let hk = Hkdf::<Sha384>::new(None, wrap_key);
    let mut seal_key = Zeroizing::new(vec![0u8; GCM_KEY_BYTES]);
    // `expand` only fails when the requested output length exceeds HKDF's
    // 255*HashLen limit (12240 bytes for SHA-384); a fixed 32-byte request
    // can never hit that, so this is unreachable in practice but still
    // surfaced as a typed error rather than unwrapped, matching this
    // module's "never panic on bad input" contract.
    hk.expand(HKDF_INFO, &mut seal_key)
        .map_err(|e| VaultError::Other(format!("HKDF expand failed: {e}")))?;
    Ok(seal_key)
}

/// Derive the signing-key seal key from the shared `.keys.wrap` material,
/// which is initialized or repaired only during enrollment.
async fn get_signing_seal_key(
    host: &dyn HostPlatform,
    initialize: bool,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
    let wrap_key = if initialize {
        let repair_path = host.config_dir().join(".keys.wrap.r");
        // `.keys.wrap` also seals `keys.enc`, so neither that state nor an
        // enrolled signing key may lose its key to a repair.
        let key_state = host.config_dir().join("keys.enc");
        let signing = signing_dir(host);
        open_key_for_write_unless_sealed(
            host,
            &wrap_path,
            &repair_path,
            Publication::Signing,
            SealedRecords {
                files: &[&key_state],
                dirs: &[SealedDir {
                    path: &signing,
                    suffixes: &[LEGACY_SIGNING_SUFFIX, SIGNING_ONLY_SUFFIX],
                    // A configured file store can share this directory. Its
                    // established-name secrets are sealed under its own key.
                    // Its entries are scanned without following links (see
                    // `SealedRecords::first`).
                    foreign: Some(&FileStoreSecrets),
                }],
            },
            // `.keys.wrap` itself is still read through links.
            Links::Follow,
        )
        .await?
    } else {
        read_key(host, &wrap_path).await?
    };
    derive_signing_seal_key(&wrap_key)
}

/// Identify a signing envelope that remains at a former signing path. This
/// probe only reads the current wrapping key, and no private material leaves
/// the signing store. A missing or invalid wrap key cannot authenticate it.
pub(super) async fn authenticates_envelope(
    host: &dyn HostPlatform,
    envelope: &str,
) -> Result<bool, VaultError> {
    let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
    // Settled read: a concurrent enrollment may be publishing this key.
    let Some(wrap_key) = read_if_present(host, &wrap_path).await? else {
        return Ok(false);
    };
    let Some(wrap_key) = decode_proof_key(host, &wrap_path, wrap_key)? else {
        return Ok(false);
    };
    authenticates_signing_seal(&wrap_key, envelope)
}

/// Whether `envelope` authenticates under the pre-ML-DSA (v1, HKDF-SHA256)
/// signing seal key derived from `wrap_key`. The plaintext is zeroized at
/// once and never parsed.
fn authenticates_legacy_envelope(wrap_key: &[u8], envelope: &str) -> bool {
    let hk = Hkdf::<Sha256>::new(None, wrap_key);
    let mut legacy_key = Zeroizing::new(vec![0u8; GCM_KEY_BYTES]);
    hk.expand(LEGACY_HKDF_INFO_V1, &mut legacy_key).is_ok()
        && decrypt_gcm(&legacy_key, envelope).is_ok()
}

/// Authenticate against the selected repair key without installing it.
///
/// A caller deleting an unambiguous secret may need to distinguish a known
/// signing identity from unknown ciphertext while `.keys.wrap.r` temporarily
/// reserves ownership. This read-only probe never promotes repair state and
/// never exposes decrypted private material.
pub(super) async fn authenticates_repair_envelope(
    host: &dyn HostPlatform,
    envelope: &str,
) -> Result<bool, VaultError> {
    let Some(wrap_key) = read_repair_candidate(host).await? else {
        return Ok(false);
    };
    authenticates_signing_seal(&wrap_key, envelope)
}

/// Read the operation-scoped wrapping keys that can prove signing ownership.
/// An unsettled or unreadable wrapping key cannot establish foreign ownership.
pub(super) async fn snapshot_wrapping_keys(host: &dyn HostPlatform) -> Vec<Zeroizing<Vec<u8>>> {
    let mut keys = Vec::new();
    for name in [KEY_WRAP_FILE, ".keys.wrap.r"] {
        let path = host.config_dir().join(name);
        if let Ok(bytes) = host
            .read_regular_file_snapshot(
                &path,
                crate::util::persistent_key::KEY_FILE_MAX_BYTES,
                true,
            )
            .await
            && let Ok(key) = crate::util::key_unlock::decode_key_uncached(
                &host.key_unlock(),
                &Zeroizing::new(bytes),
                &path.display().to_string(),
            )
        {
            keys.push(key);
        }
    }
    keys
}

/// Both supported seal derivations prove that an envelope belongs to signing.
pub(super) fn authenticates_signing_seal(
    wrap_key: &[u8],
    envelope: &str,
) -> Result<bool, VaultError> {
    let seal_key = derive_signing_seal_key(wrap_key)?;
    Ok(decrypt_gcm(&seal_key, envelope).is_ok()
        || authenticates_legacy_envelope(wrap_key, envelope))
}

/// Read the `.keys.wrap.r` repair candidate without installing it. `None`
/// when it is absent or not a valid-length key.
async fn read_repair_candidate(
    host: &dyn HostPlatform,
) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
    let mut candidate_name = wrap_path.as_os_str().to_os_string();
    candidate_name.push(".r");
    let candidate_path = PathBuf::from(candidate_name);
    // Settled read: a concurrent enrollment may be publishing this key.
    let Some(wrap_key) = read_if_present(host, &candidate_path).await? else {
        return Ok(None);
    };
    decode_proof_key(host, &candidate_path, wrap_key)
}

/// Invalid material cannot prove ownership; a locked key remains an error.
fn decode_proof_key(
    host: &dyn HostPlatform,
    path: &Path,
    bytes: Vec<u8>,
) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    let bytes = Zeroizing::new(bytes);
    match decode_key(&host.key_unlock(), &bytes, &path.display().to_string()) {
        Ok(key) => Ok(Some(key)),
        Err(VaultError::Decryption { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Classify an ambiguous entry for deletion without treating unavailable key
/// material as evidence against signing ownership. A repair key can prove
/// ownership even when the active key cannot be opened.
pub(super) async fn authenticates_for_delete(
    host: &dyn HostPlatform,
    envelope: &str,
) -> Result<bool, VaultError> {
    let active = host.config_dir().join(KEY_WRAP_FILE);
    let repair = host.config_dir().join(format!("{KEY_WRAP_FILE}.r"));
    let current = delete_key_proof(host, &active, envelope, true).await;
    let candidate = delete_key_proof(host, &repair, envelope, false).await;
    if matches!(current, Ok(Some(true))) || matches!(candidate, Ok(Some(true))) {
        return Ok(true);
    }
    current?;
    candidate?;
    Ok(false)
}

/// A missing repair candidate is normal; an occupied but invalid candidate
/// leaves ownership uncertain. Errors name the key that needs attention.
async fn delete_key_proof(
    host: &dyn HostPlatform,
    path: &Path,
    envelope: &str,
    required: bool,
) -> Result<Option<bool>, VaultError> {
    let result = async {
        let Some(bytes) = read_if_present(host, path).await? else {
            return if required {
                Err(VaultError::Decryption {
                    message: "Missing key material".to_string(),
                    path: path.display().to_string(),
                })
            } else {
                Ok(None)
            };
        };
        let key = decode_proof_key(host, path, bytes)?.ok_or_else(|| VaultError::Decryption {
            message: "Invalid key material".to_string(),
            path: path.display().to_string(),
        })?;
        let seal = derive_signing_seal_key(&key)?;
        Ok(Some(
            decrypt_gcm(&seal, envelope).is_ok() || authenticates_legacy_envelope(&key, envelope),
        ))
    }
    .await;
    result.map_err(|error| {
        let code = match &error { VaultError::Filesystem { code, .. } => code.clone(), _ => None };
        VaultError::Filesystem {
            message: format!("Cannot classify older entry because signing wrapping key {} is missing, invalid, unreadable, or locked ({error}). Restore .keys.wrap if needed, restore or repair the named key, check access and the passphrase, then retry deletion.", path.display()),
            path: path.display().to_string(), permission: "read".to_string(), code,
        }
    })
}

/// Metadata evidence available before classifying an ambiguous `.enc` entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EnvelopeAuthenticationState {
    /// Neither active nor repair wrapping state exists, so no signing
    /// envelope could have been published under the current config state.
    ProvenAbsent,
    /// The active key exists or its metadata probe was inconclusive; reading
    /// it during authentication will determine whether the entry is signing.
    ActiveMayExist,
    /// A repair candidate exists or its metadata probe was inconclusive.
    /// Ambiguous entries must be preserved until repair establishes one
    /// active key, because an active-key authentication failure is not proof
    /// that candidate-owned ciphertext belongs to the secret namespace.
    RepairCandidateMayExist,
}

/// Classify persisted wrapping state without reading secret key bytes.
pub(super) async fn envelope_authentication_state(
    host: &dyn HostPlatform,
) -> EnvelopeAuthenticationState {
    let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
    let mut candidate_name = wrap_path.as_os_str().to_os_string();
    candidate_name.push(".r");
    let candidate_path = PathBuf::from(candidate_name);
    match host.file_exists(&candidate_path).await {
        Ok(false) => {}
        Ok(true) | Err(_) => return EnvelopeAuthenticationState::RepairCandidateMayExist,
    }
    match host.file_exists(&wrap_path).await {
        Ok(false) => EnvelopeAuthenticationState::ProvenAbsent,
        Ok(true) | Err(_) => EnvelopeAuthenticationState::ActiveMayExist,
    }
}

/// Whether `envelope` was sealed under the pre-ML-DSA (v1, HKDF-SHA256) seal
/// key, i.e. it holds a classical Ed25519 key from an earlier version.
///
/// The decrypted plaintext is dropped (and zeroized) at once and never
/// parsed: this only classifies the entry so it can be refused with
/// guidance instead of a bare decryption error.
async fn is_legacy_envelope(host: &dyn HostPlatform, envelope: &str) -> bool {
    let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
    // Read only: classifying an entry must never create or repair the key.
    if let Ok(Some(wrap_key)) = read_if_present(host, &wrap_path).await {
        let wrap_key = Zeroizing::new(wrap_key);
        if authenticates_legacy_envelope(&wrap_key, envelope) {
            return true;
        }
    }
    // The entry may have been sealed under a pending repair candidate that
    // has not (yet) become the active key.
    matches!(
        read_repair_candidate(host).await,
        Ok(Some(candidate)) if authenticates_legacy_envelope(&candidate, envelope)
    )
}

fn unsupported_key_error(id: &str) -> VaultError {
    VaultError::InvalidKeyMaterial {
        message: format!(
            "The stored signing key for \"{id}\" is not a valid ML-DSA-87 private key. It may be \
             corrupt or tampered, or it may be a classical (Ed25519) key from an earlier \
             version, which is no longer supported: delete it and create a new key."
        ),
    }
}

/// Read a signing record (`.enc` or `.sig`) under `signing/`, or `None` when
/// the path is confirmed absent.
///
/// A configured file store can share `signing/`, so a writer of that store
/// could plant a link or FIFO at a signing record's name. The record is read
/// with [`HostPlatform::read_regular_file`]: never through a link, never
/// blocking on a special file, and capped at [`RECORD_MAX_BYTES`]. A link or
/// special file (`ELOOP`), an oversized file (`EFBIG`) or a host that cannot
/// read without following links (`ENOTSUP`) is an error, never absence; only
/// a confirmed-missing path is `None` (see [`read_if_present_with`]).
async fn read_record(host: &dyn HostPlatform, path: &Path) -> Result<Option<Vec<u8>>, VaultError> {
    read_if_present_with(host, path, Links::Refuse, RECORD_MAX_BYTES).await
}

/// Load and decrypt the PKCS#8 private key for `id`, or
/// [`VaultError::SigningKeyNotFound`] when no signing key exists under `id`.
async fn load_signing_key(host: &dyn HostPlatform, id: &str) -> Result<SigningKey, VaultError> {
    // Same "definitive read failure vs. disambiguating exists-probe" pattern
    // as `FileBackend::retrieve`: only a confirmed-missing entry becomes
    // `SigningKeyNotFound`; any other read failure (e.g. permissions)
    // propagates unchanged.
    let signing_only_path = signing_only_key_path(host, id);
    let established_path = signing_key_path(host, id);
    let mut stored = None;
    for path in [&signing_only_path, &established_path] {
        if let Some(data) = read_record(host, path).await? {
            stored = Some((path.to_path_buf(), data));
            break;
        }
    }
    let Some((path, data)) = stored else {
        return Err(VaultError::SigningKeyNotFound {
            message: format!("Signing key not found: {id}"),
            id: id.to_string(),
        });
    };

    let envelope = String::from_utf8(data).map_err(|e| VaultError::Decryption {
        message: format!("Signing key file is not valid UTF-8: {e}"),
        path: path.display().to_string(),
    })?;

    if path == established_path {
        let authenticates_as_signing = authenticates_envelope(host, &envelope).await?
            || authenticates_repair_envelope(host, &envelope).await?;
        if !authenticates_as_signing
            && authenticates_secret_envelope(host, &path, &envelope).await?
        {
            return Err(VaultError::SigningKeyNotFound {
                message: format!("Signing key not found: {id}"),
                id: id.to_string(),
            });
        }
        if !authenticates_as_signing {
            // A missing or malformed wrapping key, which reading never
            // recreates, is the more useful diagnosis than ownership.
            read_key(host, &host.config_dir().join(KEY_WRAP_FILE)).await?;
            return Err(VaultError::Decryption {
                message: "Failed to authenticate signing key ownership".to_string(),
                path: path.display().to_string(),
            });
        }
    }

    // Reading never creates or repairs the wrapping key. An identity sealed
    // by an earlier version under a pending repair candidate still gets
    // replacement guidance while the active key is unusable.
    let mut seal_key = match get_signing_seal_key(host, false).await {
        Ok(seal_key) => seal_key,
        Err(_) if is_legacy_envelope(host, &envelope).await => {
            return Err(unsupported_key_error(id));
        }
        Err(error) => return Err(error),
    };
    let pem = decrypt_gcm(&seal_key, &envelope);
    seal_key.zeroize();
    let pem: Zeroizing<String> = match pem {
        Ok(pem) => pem,
        Err(_) if is_legacy_envelope(host, &envelope).await => {
            return Err(unsupported_key_error(id));
        }
        Err(e) => {
            return Err(VaultError::Decryption {
                message: format!("Failed to decrypt signing key: {e}"),
                path: path.display().to_string(),
            });
        }
    };

    ml_dsa::parse_private_key_pem(&pem).map_err(|_| unsupported_key_error(id))
}

/// Enroll a new ML-DSA-87 signing keypair under `id`.
///
/// New private-key envelopes are published only at `<hex id>.sig`. The
/// established `<hex id>.enc` name is inspected solely to refuse an existing
/// legacy identity, unknown or damaged state, while permitting a proven
/// same-name secret to coexist.
///
/// # Errors
/// [`VaultError::SigningKeyAlreadyExists`] if a signing key already exists
/// under `id`; [`VaultError::InvalidAlgorithm`] if `algorithm` is not
/// `ML-DSA-87` (the sole algorithm this backend supports today).
pub(crate) async fn generate_signing_key(
    host: &dyn HostPlatform,
    id: &str,
    algorithm: SigningAlgorithm,
) -> Result<(), VaultError> {
    // `SigningAlgorithm` currently has exactly one variant (`MlDsa87`); this
    // match is exhaustive today and, if a second algorithm is ever added,
    // will fail to compile until this backend explicitly decides whether it
    // supports it — the correct place to add the `InvalidAlgorithm` branch
    // rather than a runtime default that could silently mis-handle it.
    match algorithm {
        SigningAlgorithm::MlDsa87 => {}
    }

    let signing_only_path = signing_only_key_path(host, id);
    match host.file_exists(&signing_only_path).await {
        Ok(true) => {
            return Err(VaultError::SigningKeyAlreadyExists {
                message: format!("Signing key already exists: {id}"),
                id: id.to_string(),
            });
        }
        Ok(false) => {}
        Err(e) => return Err(e),
    }

    let established_path = signing_key_path(host, id);
    if let Some(data) = read_record(host, &established_path).await? {
        let Ok(envelope) = std::str::from_utf8(&data) else {
            return Err(VaultError::SigningKeyAlreadyExists {
                message: format!("Signing key already exists: {id}"),
                id: id.to_string(),
            });
        };
        if authenticates_envelope(host, envelope).await? {
            return Err(VaultError::SigningKeyAlreadyExists {
                message: format!("Signing key already exists: {id}"),
                id: id.to_string(),
            });
        }
        if !authenticates_secret_envelope(host, &established_path, envelope).await? {
            // Unknown or damaged established-name state may be a signing
            // identity whose wrapping material is temporarily unavailable.
            // Preserve it instead of silently enrolling a replacement.
            return Err(VaultError::SigningKeyAlreadyExists {
                message: format!("Signing key already exists: {id}"),
                id: id.to_string(),
            });
        }
    }

    let signing_key = ml_dsa::generate_signing_key()?;
    let pem = ml_dsa::private_key_to_pem(&signing_key)?;
    drop(signing_key);

    let seal_key = get_signing_seal_key(host, true).await?;
    let envelope = encrypt_gcm(&seal_key, &pem)?;
    drop(seal_key);

    if !host
        .write_file_if_absent(&signing_only_path, envelope.as_bytes(), 0o600)
        .await?
    {
        return Err(VaultError::SigningKeyAlreadyExists {
            message: format!("Signing key already exists: {id}"),
            id: id.to_string(),
        });
    }

    // An older release can publish at `.enc` while this release publishes at
    // `.sig`. Re-check the legacy name after publication so the new identity
    // cannot shadow an enrollment that won that mixed-version race. Both
    // publishers check after publishing, so at least one overlapping attempt
    // withdraws; both may withdraw, which fails closed (retry enrolls).
    match sole_identity_after_publication(host, &established_path).await {
        Ok(true) => Ok(()),
        Ok(false) => {
            host.delete_file(&signing_only_path).await?;
            Err(VaultError::SigningKeyAlreadyExists {
                message: format!(
                    "Signing key already exists or is being enrolled concurrently: {id}"
                ),
                id: id.to_string(),
            })
        }
        Err(error) => {
            host.delete_file(&signing_only_path).await?;
            Err(error)
        }
    }
}

/// Whether the identity just published at `.sig` is the only signing identity
/// for its id, i.e. no older release enrolled at `.enc` concurrently.
async fn sole_identity_after_publication(
    host: &dyn HostPlatform,
    established_path: &Path,
) -> Result<bool, VaultError> {
    // Anything other than a proven secret at `.enc` may be an identity
    // published concurrently by an older release. Absence is safe because a
    // later legacy publisher detects the already-published `.sig` identity.
    match read_record(host, established_path).await? {
        Some(data) => match std::str::from_utf8(&data) {
            Ok(envelope) => authenticates_secret_envelope(host, established_path, envelope).await,
            Err(_) => Ok(false),
        },
        None => Ok(true),
    }
}

/// Return the public half of the signing key stored under `id`.
///
/// # Errors
/// [`VaultError::SigningKeyNotFound`] if no signing key exists under `id`.
pub(crate) async fn get_public_key(
    host: &dyn HostPlatform,
    id: &str,
) -> Result<SigningPublicKey, VaultError> {
    let signing_key = load_signing_key(host, id).await?;
    let verifying_key = ml_dsa::verifying_key(&signing_key);
    let public_key_pem = ml_dsa::public_key_to_pem(&verifying_key)?;
    let kid = ml_dsa::kid_for_verifying_key(&verifying_key);

    Ok(SigningPublicKey {
        public_key_pem,
        algorithm: SigningAlgorithm::MlDsa87,
        kid,
    })
}

/// Sign `data` with the private key stored under `id`. The private key never
/// leaves this module — only the resulting signature bytes are returned.
///
/// # Errors
/// [`VaultError::SigningKeyNotFound`] if no signing key exists under `id`.
pub(crate) async fn sign_with_key(
    host: &dyn HostPlatform,
    id: &str,
    data: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let signing_key = load_signing_key(host, id).await?;
    Ok(ml_dsa::sign(&signing_key, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ExecOptions, ExecOutput, Platform};
    use crate::util::persistent_key::open_key_for_write;
    use std::collections::{HashMap, HashSet};
    use std::path::Path;
    use std::sync::Mutex;

    struct TestHost {
        files: Mutex<HashMap<PathBuf, Vec<u8>>>,
        config_dir: PathBuf,
        deny_write: Mutex<HashSet<PathBuf>>,
        /// Deny every write whose parent directory equals this path,
        /// regardless of filename.
        deny_write_under: Mutex<Option<PathBuf>>,
        /// Model a host that supports atomic publication in the signing directory
        /// but cannot do it for the wrapping key in the config directory.
        no_atomic_wrap: bool,
        missing_key_barrier: Option<tokio::sync::Barrier>,
        /// Missing paths synchronized by `missing_key_barrier`. Collision-only
        /// probes are excluded so the double can model the two publication
        /// races the test intends without imposing lockstep on every lookup.
        barrier_missing_paths: HashSet<PathBuf>,
        /// Runs once, right after `write_file_if_absent` publishes the given
        /// path, to model a concurrent writer acting at that moment.
        after_publish: Mutex<Option<AfterPublish>>,
        /// Paths that model a link to their stored content: `read_file`
        /// follows it, while `read_regular_file` refuses it with `ELOOP`, as
        /// the real hosts do for a link, FIFO or other special file.
        links: std::sync::Arc<Mutex<HashSet<PathBuf>>>,
    }

    type AfterPublish = (
        PathBuf,
        Box<dyn FnOnce(&mut HashMap<PathBuf, Vec<u8>>) + Send>,
    );

    impl TestHost {
        fn new() -> Self {
            Self {
                files: Mutex::new(HashMap::new()),
                config_dir: PathBuf::from("/test/config"),
                deny_write: Mutex::new(HashSet::new()),
                deny_write_under: Mutex::new(None),
                no_atomic_wrap: false,
                missing_key_barrier: None,
                barrier_missing_paths: HashSet::new(),
                after_publish: Mutex::new(None),
                links: std::sync::Arc::new(Mutex::new(HashSet::new())),
            }
        }
    }

    #[async_trait::async_trait]
    impl HostPlatform for TestHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            crate::backend::KeyUnlock::development_plain_key()
        }
        async fn exec(
            &self,
            _cmd: &str,
            _args: &[&str],
            _options: ExecOptions<'_>,
        ) -> Result<ExecOutput, VaultError> {
            Ok(ExecOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: 0,
            })
        }
        async fn read_file(&self, path: &Path) -> Result<Vec<u8>, VaultError> {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| VaultError::Other(format!("Not found: {}", path.display())))
        }
        /// Refuses a path marked in `links`, as the real hosts refuse a
        /// link or special file; anything else reads as `read_file` does.
        async fn read_regular_file(
            &self,
            path: &Path,
            _max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            if self.links.lock().unwrap().contains(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Not a regular file: {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: Some("ELOOP".to_string()),
                });
            }
            self.read_file(path).await
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<(), VaultError> {
            if self.deny_write.lock().unwrap().contains(path)
                || self.deny_write_under.lock().unwrap().as_deref() == path.parent()
            {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied writing {}", path.display()),
                    path: path.display().to_string(),
                    permission: "write".to_string(),
                    code: None,
                });
            }
            self.files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), content.to_vec());
            Ok(())
        }
        async fn publish_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<bool, VaultError> {
            use std::collections::hash_map::Entry;
            let mut files = self.files.lock().unwrap();
            if let Entry::Vacant(entry) = files.entry(path.to_path_buf()) {
                entry.insert(content.to_vec());
                Ok(true)
            } else {
                Ok(false)
            }
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            let exists = self.files.lock().unwrap().contains_key(path);
            if !exists
                && self.barrier_missing_paths.contains(path)
                && let Some(barrier) = &self.missing_key_barrier
            {
                barrier.wait().await;
            }
            Ok(exists)
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            self.files.lock().unwrap().remove(path);
            Ok(())
        }
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            if self.write_file_if_absent(path, content, 0o600).await? {
                Ok(())
            } else {
                Err(VaultError::Filesystem {
                    message: "Lock contention".into(),
                    path: path.display().to_string(),
                    permission: "lock".into(),
                    code: Some("EEXIST".into()),
                })
            }
        }
        async fn write_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<bool, VaultError> {
            use std::collections::hash_map::Entry;

            if self.no_atomic_wrap && path.parent() == Some(self.config_dir()) {
                return Err(VaultError::LockingNotSupported {
                    message: "Atomic wrapping-key publication unavailable".to_owned(),
                });
            }
            if self.deny_write_under.lock().unwrap().as_deref() == path.parent() {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied writing {}", path.display()),
                    path: path.display().to_string(),
                    permission: "write".to_string(),
                    code: None,
                });
            }
            let mut files = self.files.lock().unwrap();
            match files.entry(path.to_path_buf()) {
                Entry::Occupied(_) => return Ok(false),
                Entry::Vacant(entry) => {
                    entry.insert(content.to_vec());
                }
            }
            let mut hook = self.after_publish.lock().unwrap();
            if hook.as_ref().is_some_and(|(target, _)| target == path)
                && let Some((_, run)) = hook.take()
            {
                run(&mut files);
            }
            Ok(true)
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            let files = self.files.lock().unwrap();
            let prefix = path.to_path_buf();
            Ok(files
                .keys()
                .filter_map(|k| {
                    if k.parent() == Some(&prefix) {
                        k.file_name().and_then(|n| n.to_str()).map(String::from)
                    } else {
                        None
                    }
                })
                .collect())
        }
        fn platform(&self) -> Platform {
            Platform::Linux
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    #[tokio::test]
    async fn enrollment_requires_atomic_wrap_key_publication() {
        let host = TestHost {
            no_atomic_wrap: true,
            ..TestHost::new()
        };
        let err = generate_signing_key(&host, "release", SigningAlgorithm::MlDsa87)
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::LockingNotSupported { .. }));
        assert!(host.files.lock().unwrap().is_empty());
    }

    // -----------------------------------------------------------------
    // AC1 — sign_with_key round-trips through the public key; wrong/absent
    // signing-key id returns a typed error, not a panic.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn reading_signing_record_does_not_replace_missing_wrapping_key() {
        let host = TestHost::new();
        generate_signing_key(&host, "record", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let path = host.config_dir().join(KEY_WRAP_FILE);
        host.delete_file(&path).await.unwrap();

        assert!(matches!(get_public_key(&host, "record").await,
            Err(VaultError::Decryption { message, .. }) if message.contains("Missing key material")));
        assert!(!host.file_exists(&path).await.unwrap());
    }

    #[tokio::test]
    async fn sign_with_key_produces_a_signature_verifiable_against_the_public_key() {
        let host = TestHost::new();
        generate_signing_key(&host, "my-key", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let public_key = get_public_key(&host, "my-key").await.unwrap();
        let message = b"vaultkeeper issue #289";
        let signature = sign_with_key(&host, "my-key", message).await.unwrap();

        let verifying_key =
            crate::signing::ml_dsa::parse_public_key_pem(&public_key.public_key_pem).unwrap();
        assert!(crate::signing::ml_dsa::verify(
            &verifying_key,
            message,
            &signature
        ));
        assert_eq!(public_key.algorithm, SigningAlgorithm::MlDsa87);
    }

    #[tokio::test]
    async fn sign_with_key_absent_id_returns_typed_error_not_panic() {
        let host = TestHost::new();
        let err = sign_with_key(&host, "no-such-key", b"data")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::SigningKeyNotFound { id, .. } if id == "no-such-key"));
    }

    #[tokio::test]
    async fn get_public_key_absent_id_returns_typed_error() {
        let host = TestHost::new();
        let err = get_public_key(&host, "ghost").await.unwrap_err();
        assert!(matches!(err, VaultError::SigningKeyNotFound { .. }));
    }

    #[tokio::test]
    async fn generate_signing_key_rejects_duplicate_id() {
        let host = TestHost::new();
        generate_signing_key(&host, "dup", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let err = generate_signing_key(&host, "dup", SigningAlgorithm::MlDsa87)
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::SigningKeyAlreadyExists { id, .. } if id == "dup"));
    }

    #[tokio::test]
    async fn concurrent_creation_has_one_winner_whose_public_key_is_persisted() {
        // Gate both the absent signing-only probe and the absent wrapping-key probe.
        let id = "concurrent-key";
        let mut host = TestHost::new();
        host.missing_key_barrier = Some(tokio::sync::Barrier::new(2));
        host.barrier_missing_paths = HashSet::from([
            signing_only_key_path(&host, id),
            host.config_dir.join(KEY_WRAP_FILE),
        ]);
        let enroll = || async {
            generate_signing_key(&host, id, SigningAlgorithm::MlDsa87).await?;
            get_public_key(&host, id).await
        };
        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(enroll(), enroll())
        })
        .await
        .expect("both enrollment attempts must finish");
        let (winner, loser) = match (first, second) {
            (Ok(key), Err(err)) | (Err(err), Ok(key)) => (key, err),
            outcome => panic!("expected one successful enrollment, got {outcome:?}"),
        };
        assert!(matches!(loser, VaultError::SigningKeyAlreadyExists { .. }));

        let reopened = TestHost {
            files: Mutex::new(std::mem::take(&mut *host.files.lock().unwrap())),
            ..TestHost::new()
        };
        let persisted = get_public_key(&reopened, id).await.unwrap();
        assert_eq!(winner.public_key_pem, persisted.public_key_pem);
        assert_eq!(winner.kid, persisted.kid);
        assert_eq!(winner.algorithm, persisted.algorithm);
    }

    // -----------------------------------------------------------------
    // AC2 — the private key is stored only under signing/, never in
    // keys.enc, never retrievable via SecretBackend::retrieve, never in a
    // token claim (the return types here structurally guarantee the latter:
    // sign_with_key returns Vec<u8> signature bytes, get_public_key returns
    // only the public half).
    // -----------------------------------------------------------------

    /// Place a file-backend secret at the established `.enc` name in the
    /// signing directory, so enrollment selects the `.sig` name.
    fn seed_secret_at_established_name(host: &TestHost, id: &str) {
        let key = [7u8; GCM_KEY_BYTES];
        let envelope = encrypt_gcm(&key, "the-secret-value").unwrap();
        let mut files = host.files.lock().unwrap();
        files.insert(signing_dir(host).join(".key"), key.to_vec());
        files.insert(signing_key_path(host, id), envelope.into_bytes());
    }

    #[tokio::test]
    async fn signing_only_enrollment_withdraws_when_a_concurrent_legacy_identity_appears() {
        let host = TestHost::new();
        let sig_path = signing_only_key_path(&host, "raced");
        let enc_path = signing_key_path(&host, "raced");
        let concurrent = b"concurrent-identity".to_vec();
        let injected = concurrent.clone();
        let target = enc_path.clone();
        *host.after_publish.lock().unwrap() = Some((
            sig_path.clone(),
            Box::new(move |files| {
                files.insert(target, injected);
            }),
        ));

        let err = generate_signing_key(&host, "raced", SigningAlgorithm::MlDsa87)
            .await
            .unwrap_err();

        assert!(matches!(err, VaultError::SigningKeyAlreadyExists { .. }));
        let files = host.files.lock().unwrap();
        assert!(
            !files.contains_key(&sig_path),
            "the new .sig identity must be withdrawn"
        );
        assert_eq!(files.get(&enc_path), Some(&concurrent));
    }

    #[tokio::test]
    async fn signing_only_enrollment_withdraws_when_the_secret_is_replaced_by_an_identity() {
        let host = TestHost::new();
        seed_secret_at_established_name(&host, "raced");
        let sig_path = signing_only_key_path(&host, "raced");
        let enc_path = signing_key_path(&host, "raced");
        // A concurrent enrollment's sealed identity, published at `.enc`
        // after the same-id secret was deleted.
        let seal_key = get_signing_seal_key(&host, true).await.unwrap();
        let concurrent = encrypt_gcm(&seal_key, "concurrent-identity")
            .unwrap()
            .into_bytes();
        let injected = concurrent.clone();
        let target = enc_path.clone();
        *host.after_publish.lock().unwrap() = Some((
            sig_path.clone(),
            Box::new(move |files| {
                files.insert(target, injected);
            }),
        ));

        let err = generate_signing_key(&host, "raced", SigningAlgorithm::MlDsa87)
            .await
            .unwrap_err();

        assert!(matches!(err, VaultError::SigningKeyAlreadyExists { .. }));
        let files = host.files.lock().unwrap();
        assert!(
            !files.contains_key(&sig_path),
            "a .sig identity must not shadow the concurrent .enc identity"
        );
        assert_eq!(files.get(&enc_path), Some(&concurrent));
    }

    fn is_not_regular(result: &Result<impl std::fmt::Debug, VaultError>) -> bool {
        matches!(result, Err(VaultError::Filesystem { code: Some(code), .. }) if code == "ELOOP")
    }

    /// Issue #471: signing records live in `signing/`, which a configured
    /// file store can share, so a link planted at a signing record's name is
    /// refused rather than followed. Following a `.sig` link to another
    /// identity's record would hand out that identity's key under this id.
    #[tokio::test]
    async fn signing_records_planted_as_links_are_refused_not_followed() {
        let host = TestHost::new();
        generate_signing_key(&host, "real", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let real = host
            .files
            .lock()
            .unwrap()
            .get(&signing_only_key_path(&host, "real"))
            .cloned()
            .unwrap();
        // `.sig` and `.enc` "links" to the real identity's record.
        for path in [
            signing_only_key_path(&host, "via-sig"),
            signing_key_path(&host, "via-enc"),
        ] {
            host.files
                .lock()
                .unwrap()
                .insert(path.clone(), real.clone());
            host.links.lock().unwrap().insert(path);
        }

        for id in ["via-sig", "via-enc"] {
            let result = get_public_key(&host, id).await;
            assert!(is_not_regular(&result), "{id}: {result:?}");
            let result = sign_with_key(&host, id, b"payload").await;
            assert!(is_not_regular(&result), "{id}: {result:?}");
        }
        // Enrollment reads the established name to decide ownership.
        let result = generate_signing_key(&host, "via-enc", SigningAlgorithm::MlDsa87).await;
        assert!(is_not_regular(&result), "{result:?}");
    }

    /// Issue #471: the post-publication check of a `.sig` enrollment reads
    /// the same id's `.enc` without following a link. A link swapped in for
    /// the secret there is not proof that a secret still owns the name, so
    /// the enrollment is withdrawn instead of succeeding.
    #[tokio::test]
    async fn signing_only_enrollment_withdraws_when_the_secret_is_swapped_for_a_link() {
        let host = TestHost::new();
        seed_secret_at_established_name(&host, "raced");
        let sig_path = signing_only_key_path(&host, "raced");
        let enc_path = signing_key_path(&host, "raced");
        let links = std::sync::Arc::clone(&host.links);
        let target = enc_path.clone();
        *host.after_publish.lock().unwrap() = Some((
            sig_path.clone(),
            Box::new(move |_files| {
                links.lock().unwrap().insert(target);
            }),
        ));

        let result = generate_signing_key(&host, "raced", SigningAlgorithm::MlDsa87).await;

        assert!(is_not_regular(&result), "{result:?}");
        assert!(
            !host.files.lock().unwrap().contains_key(&sig_path),
            "the .sig identity must be withdrawn"
        );
    }

    #[tokio::test]
    async fn signing_only_enrollment_keeps_its_identity_while_the_secret_remains() {
        let host = TestHost::new();
        seed_secret_at_established_name(&host, "coexist");
        generate_signing_key(&host, "coexist", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        assert!(
            host.files
                .lock()
                .unwrap()
                .contains_key(&signing_only_key_path(&host, "coexist"))
        );
        get_public_key(&host, "coexist").await.unwrap();
    }

    #[tokio::test]
    async fn private_key_lives_only_under_signing_dir_not_keys_enc() {
        let host = TestHost::new();
        generate_signing_key(&host, "secret-key-name", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let files = host.files.lock().unwrap();
        // Exactly two files were written: the shared `.keys.wrap` (created
        // on first HKDF derivation) and the sealed signing-key entry under
        // `signing/`. Neither `keys.enc` nor anything under `file/` exists.
        let paths: Vec<&PathBuf> = files.keys().collect();
        assert!(
            paths
                .iter()
                .all(|p| !p.to_string_lossy().contains("keys.enc")),
            "signing-key generation must never touch keys.enc: {paths:?}"
        );
        assert!(
            paths.iter().any(|p| p
                .parent()
                .is_some_and(|parent| parent.ends_with(SIGNING_DIR))),
            "expected an entry under signing/: {paths:?}"
        );
    }

    #[tokio::test]
    async fn private_key_material_absent_from_the_sealed_entry_and_pem_only_reachable_via_load() {
        let host = TestHost::new();
        generate_signing_key(&host, "leak-check", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        // The raw on-disk bytes are the GCM envelope, not the PEM/DER key
        // material — encrypted, not merely encoded.
        let path = signing_only_key_path(&host, "leak-check");
        let raw = host.read_file(&path).await.unwrap();
        let raw = String::from_utf8(raw).unwrap();
        assert!(!raw.contains("PRIVATE KEY"));
        assert_eq!(raw.split(':').count(), 3);
    }

    // -----------------------------------------------------------------
    // AC3 — HKDF-derived seal key is namespaced separately from the secret
    // path; a signing key and a stored secret with the same name coexist.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn signing_seal_key_is_hkdf_derived_and_distinct_from_the_raw_wrap_key() {
        let host = TestHost::new();
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        let seal_key = get_signing_seal_key(&host, true).await.unwrap();
        let wrap_key = read_key(&host, &wrap_path).await.unwrap();

        assert_eq!(seal_key.len(), GCM_KEY_BYTES);
        assert_ne!(
            seal_key.as_slice(),
            wrap_key.as_slice(),
            "the HKDF-derived seal key must not equal the raw .keys.wrap bytes"
        );

        // Deterministic: deriving again from the same wrap material yields
        // the same seal key (HKDF is deterministic given the same IKM/info).
        let seal_key_again = get_signing_seal_key(&host, true).await.unwrap();
        assert_eq!(seal_key, seal_key_again);
    }

    /// A well-formed envelope sealed under a key no test holds. A directory
    /// entry that is not an envelope cannot be sealed under any key, so it
    /// would not count as a record.
    fn sealed_envelope() -> String {
        let mut lost = [0u8; GCM_KEY_BYTES];
        getrandom::fill(&mut lost).unwrap();
        encrypt_gcm(&lost, "sealed").unwrap()
    }

    /// `.keys.wrap` seals both `keys.enc` and every enrolled signing key, so
    /// enrollment must not repair a malformed wrap key while either exists.
    #[tokio::test]
    async fn enrollment_refuses_to_replace_a_malformed_wrap_key_under_sealed_records() {
        let wrap_path = PathBuf::from("/test/config").join(KEY_WRAP_FILE);
        let malformed = vec![3; GCM_KEY_BYTES + 1];
        for record in ["keys.enc", "signing/existing.enc"] {
            let host = TestHost::new();
            let record = host.config_dir().join(record);
            host.files
                .lock()
                .unwrap()
                .insert(record, sealed_envelope().into_bytes());
            host.files
                .lock()
                .unwrap()
                .insert(wrap_path.clone(), malformed.clone());

            let err = get_signing_seal_key(&host, true).await.unwrap_err();
            assert!(
                matches!(&err, VaultError::Decryption { message, .. }
                    if message.contains("sealed records depend on it")),
                "{err:?}"
            );
            assert_eq!(host.read_file(&wrap_path).await.unwrap(), malformed);
        }

        // With nothing sealed under it yet, enrollment may still repair it.
        let host = TestHost::new();
        host.files
            .lock()
            .unwrap()
            .insert(wrap_path.clone(), malformed.clone());
        get_signing_seal_key(&host, true).await.unwrap();
        assert_eq!(
            host.read_file(&wrap_path).await.unwrap().len(),
            GCM_KEY_BYTES
        );
    }

    /// A missing `.keys.wrap` cannot be recreated under existing sealed
    /// records either: a fresh key could never open them.
    #[tokio::test]
    async fn enrollment_refuses_to_recreate_a_missing_wrap_key_under_sealed_records() {
        let wrap_path = PathBuf::from("/test/config").join(KEY_WRAP_FILE);
        // Current `.sig` identities are sealed under the same key as legacy
        // `.enc` identities.
        for record in ["keys.enc", "signing/existing.enc", "signing/existing.sig"] {
            let host = TestHost::new();
            let record = host.config_dir().join(record);
            host.files
                .lock()
                .unwrap()
                .insert(record, sealed_envelope().into_bytes());

            let err = get_signing_seal_key(&host, true).await.unwrap_err();
            assert!(
                matches!(&err, VaultError::Decryption { message, .. }
                    if message.contains("Refusing to create a new key")),
                "{err:?}"
            );
            assert!(!host.file_exists(&wrap_path).await.unwrap());
        }
    }

    /// A configured file store can share the signing directory. A secret it
    /// sealed at an established `.enc` name under its own `.key` does not
    /// depend on `.keys.wrap`, so it does not block the first enrollment;
    /// the enrollment takes the signing-only filename beside it.
    #[tokio::test]
    async fn file_store_secrets_in_the_signing_directory_do_not_block_first_enrollment() {
        let host = TestHost::new();
        seed_secret_at_established_name(&host, "shared");
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        assert!(!host.file_exists(&wrap_path).await.unwrap());

        generate_signing_key(&host, "shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        assert!(host.file_exists(&wrap_path).await.unwrap());
        assert!(
            host.file_exists(&signing_only_key_path(&host, "shared"))
                .await
                .unwrap()
        );
        get_public_key(&host, "shared").await.unwrap();

        // An established-name envelope that authenticates under neither key
        // still fails closed.
        let host = TestHost::new();
        host.files.lock().unwrap().insert(
            signing_key_path(&host, "unknown"),
            sealed_envelope().into_bytes(),
        );
        let err = get_signing_seal_key(&host, true).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, .. }
                if message.contains("Refusing to create a new key")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn signing_key_and_secret_with_the_same_name_coexist_without_collision() {
        use crate::backend::{FileBackend, SecretBackend};
        use std::sync::Arc;

        let host = Arc::new(TestHost::new());
        let backend = FileBackend::new(host.clone());

        // Same caller-facing name used for both a stored secret and a
        // signing key.
        backend
            .store("shared-name", "the-secret-value")
            .await
            .unwrap();
        generate_signing_key(host.as_ref(), "shared-name", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        // Both are independently readable/usable, unaffected by the other.
        let secret = backend.retrieve("shared-name").await.unwrap();
        assert_eq!(secret, "the-secret-value");

        let signature = sign_with_key(host.as_ref(), "shared-name", b"msg")
            .await
            .unwrap();
        let public_key = get_public_key(host.as_ref(), "shared-name").await.unwrap();
        let verifying_key =
            crate::signing::ml_dsa::parse_public_key_pem(&public_key.public_key_pem).unwrap();
        assert!(crate::signing::ml_dsa::verify(
            &verifying_key,
            b"msg",
            &signature
        ));

        // Deleting the stored secret under the shared name must not touch
        // the signing key sealed under a wholly separate `signing/`
        // directory and HKDF namespace — it must still load and sign
        // exactly as before.
        backend.delete("shared-name").await.unwrap();
        assert!(!backend.exists("shared-name").await.unwrap());

        let signature_after_delete = sign_with_key(host.as_ref(), "shared-name", b"msg")
            .await
            .unwrap();
        let public_key_after_delete = get_public_key(host.as_ref(), "shared-name").await.unwrap();
        assert_eq!(
            public_key_after_delete.public_key_pem, public_key.public_key_pem,
            "the signing key must be unaffected by deleting the coexisting secret"
        );
        assert!(crate::signing::ml_dsa::verify(
            &verifying_key,
            b"msg",
            &signature_after_delete
        ));
    }

    // -----------------------------------------------------------------
    // AC4 — atomic writes: an interrupted write never leaves a partial
    // signing/ file readable as a key.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn interrupted_write_leaves_no_partial_signing_file_readable_as_a_key() {
        let host = TestHost::new();
        let final_path = signing_only_key_path(&host, "interrupted");

        *host.deny_write_under.lock().unwrap() = final_path.parent().map(Path::to_path_buf);
        let err = generate_signing_key(&host, "interrupted", SigningAlgorithm::MlDsa87)
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::Filesystem { .. }));

        assert!(!host.file_exists(&final_path).await.unwrap());
        let err = load_signing_key(&host, "interrupted").await.unwrap_err();
        assert!(matches!(err, VaultError::SigningKeyNotFound { .. }));
    }

    #[tokio::test]
    async fn successful_write_leaves_no_leftover_temp_file() {
        let host = TestHost::new();
        generate_signing_key(&host, "clean-write", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let files = host.files.lock().unwrap();
        assert!(
            files.keys().all(|p| !p.to_string_lossy().ends_with(".tmp")),
            "no temp file should survive a successful atomic write: {:?}",
            files.keys().collect::<Vec<_>>()
        );
    }

    // -----------------------------------------------------------------
    // AC5 — tampering with a sealed signing/ file is detected by GCM
    // authentication and surfaces a typed error, never a garbage key.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn tampered_sealed_file_is_detected_not_a_garbage_key() {
        let host = TestHost::new();
        generate_signing_key(&host, "tamper-me", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let path = signing_only_key_path(&host, "tamper-me");
        let envelope = String::from_utf8(host.read_file(&path).await.unwrap()).unwrap();
        let parts: Vec<&str> = envelope.split(':').collect();
        let mut ct = Base64::decode_vec(parts[2]).unwrap();
        if !ct.is_empty() {
            ct[0] ^= 0xff;
        }
        let tampered = format!("{}:{}:{}", parts[0], parts[1], Base64::encode_string(&ct));
        host.write_file(&path, tampered.as_bytes(), 0o600)
            .await
            .unwrap();

        let err = get_public_key(&host, "tamper-me").await.unwrap_err();
        assert!(
            matches!(err, VaultError::Decryption { .. }),
            "expected VaultError::Decryption, got {err:?}"
        );

        let err = sign_with_key(&host, "tamper-me", b"data")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::Decryption { .. }));
    }

    #[tokio::test]
    async fn legacy_ed25519_entry_is_refused_with_replacement_guidance() {
        // Seal an entry exactly as earlier versions did: HKDF-SHA256 under
        // the v1 label, holding an Ed25519 PKCS#8 PEM.
        const ED25519_PKCS8_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
             MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n\
             -----END PRIVATE KEY-----\n";
        let host = TestHost::new();
        let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
        let wrap_key = open_key_for_write(&host, &wrap_path, None, Publication::Signing)
            .await
            .unwrap();
        let mut legacy_key = vec![0u8; GCM_KEY_BYTES];
        Hkdf::<Sha256>::new(None, &wrap_key)
            .expand(LEGACY_HKDF_INFO_V1, &mut legacy_key)
            .unwrap();
        let envelope = encrypt_gcm(&legacy_key, ED25519_PKCS8_PEM).unwrap();
        let path = signing_key_path(&host, "legacy");
        host.write_file(&path, envelope.as_bytes(), 0o600)
            .await
            .unwrap();

        for err in [
            get_public_key(&host, "legacy").await.unwrap_err(),
            sign_with_key(&host, "legacy", b"data").await.unwrap_err(),
        ] {
            match err {
                VaultError::InvalidKeyMaterial { message } => {
                    assert!(message.contains("Ed25519"), "{message}");
                    assert!(
                        message.contains("delete it and create a new key"),
                        "{message}"
                    );
                }
                other => panic!("expected InvalidKeyMaterial, got {other:?}"),
            }
        }
    }

    /// A v1 (Ed25519) identity sealed under a pending `.keys.wrap.r` repair
    /// candidate is still a signing identity: it must get the replacement
    /// guidance, not an ownership/decryption failure, whether the active key
    /// is missing or damaged.
    #[tokio::test]
    async fn legacy_ed25519_entry_under_repair_candidate_gets_replacement_guidance() {
        const ED25519_PKCS8_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
             MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n\
             -----END PRIVATE KEY-----\n";
        for active in [None, Some(vec![1u8; 5])] {
            let host = TestHost::new();
            let wrap_path = host.config_dir().join(KEY_WRAP_FILE);
            let candidate_path = host.config_dir().join(".keys.wrap.r");
            let candidate = [9u8; GCM_KEY_BYTES];
            host.write_file(&candidate_path, &candidate, 0o600)
                .await
                .unwrap();
            if let Some(active) = &active {
                host.write_file(&wrap_path, active, 0o600).await.unwrap();
            }
            let mut legacy_key = vec![0u8; GCM_KEY_BYTES];
            Hkdf::<Sha256>::new(None, &candidate)
                .expand(LEGACY_HKDF_INFO_V1, &mut legacy_key)
                .unwrap();
            let envelope = encrypt_gcm(&legacy_key, ED25519_PKCS8_PEM).unwrap();
            assert!(
                authenticates_repair_envelope(&host, &envelope)
                    .await
                    .unwrap()
            );
            host.write_file(
                &signing_key_path(&host, "legacy"),
                envelope.as_bytes(),
                0o600,
            )
            .await
            .unwrap();

            match get_public_key(&host, "legacy").await.unwrap_err() {
                VaultError::InvalidKeyMaterial { message } => {
                    assert!(
                        message.contains("delete it and create a new key"),
                        "{message}"
                    );
                }
                other => panic!("expected InvalidKeyMaterial for {active:?}, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn garbage_bytes_in_place_of_a_sealed_file_returns_typed_error_not_panic() {
        let host = TestHost::new();
        let path = signing_key_path(&host, "garbage");
        host.write_file(&path, b"not-an-envelope-at-all", 0o600)
            .await
            .unwrap();

        let err = get_public_key(&host, "garbage").await.unwrap_err();
        assert!(matches!(err, VaultError::Decryption { .. }));
    }

    // -----------------------------------------------------------------
    // FileBackend is the first production SigningBackend. The golden-vector
    // tests in `tests/unit_tests.rs::signing` only ever exercise
    // `create_detached_jws`/`verify_detached_jws` against an in-memory test
    // double (`FixtureSigningBackend`), which never touches this module. The
    // fixture private key has no seam to import into `FileBackend`'s sealed
    // `signing/` storage without adding public API solely for this test, so
    // this instead proves the real backend end-to-end: a freshly generated
    // key, signed and verified through the same `crate::signing` module the
    // golden vectors exercise, using only the backend's own
    // `get_public_key` output — never a key reached into directly.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn file_backend_signing_key_round_trips_through_create_and_verify_detached_jws() {
        use crate::backend::{FileBackend, SigningBackend};
        use crate::signing::{create_detached_jws, verify_detached_jws};
        use crate::types::VerifyRequest;
        use std::sync::Arc;

        let host = Arc::new(TestHost::new());
        let backend = FileBackend::new(host);
        backend
            .generate_signing_key("real-backend-key", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let public_key = backend.get_public_key("real-backend-key").await.unwrap();
        let payload = b"vaultkeeper issue #289 real-backend round-trip coverage";

        let jws = create_detached_jws(&backend, &public_key, "real-backend-key", payload)
            .await
            .unwrap();

        let verified = verify_detached_jws(&VerifyRequest {
            payload: payload.to_vec(),
            jws: jws.clone(),
            public_key: public_key.public_key_pem.clone(),
        })
        .unwrap();
        assert!(
            verified,
            "a JWS signed by the real FileBackend must verify against its own public key"
        );

        // A tampered payload must fail verification — proves this is a real
        // signature check, not a JWS that verifies unconditionally.
        let tampered = verify_detached_jws(&VerifyRequest {
            payload: b"a different payload entirely".to_vec(),
            jws,
            public_key: public_key.public_key_pem,
        })
        .unwrap();
        assert!(!tampered);
    }
}
