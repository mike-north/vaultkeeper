//! Encrypted file fallback backend.
//!
//! Stores secrets encrypted with AES-256-GCM. Each secret is stored as an
//! individual encrypted file under the configured directory, or `<config_dir>/file/`
//! by default. A protected 32-byte key in that directory encrypts the entries.
//!
//! Encrypted file format (all parts base64-encoded, colon-separated):
//!   `<iv>:<authTag>:<ciphertext>`

use crate::backend::signing_store;
use crate::backend::types::{
    HostPlatform, ListableBackend, Platform, SecretBackend, SigningBackend,
};

use crate::errors::VaultError;
use crate::types::{SigningAlgorithm, SigningPublicKey};
use crate::util::persistent_key::{
    self, ForeignRecords, Publication, SealedDir, SealedRecords, open_key_for_write_unless_sealed,
    read_key,
};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64ct::{Base64, Encoding};
use std::collections::HashSet;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

const KEY_FILE: &str = ".key";
/// Shared candidate used to select one replacement for malformed key material.
const KEY_REPAIR_FILE: &str = ".k.r";
/// Where the TypeScript `FileBackend` seals signing identities under `.key`.
const TS_SIGNING_DIR: &str = "signing-keys";
/// Established filename suffix, also used by the TypeScript file backend.
const SECRET_SUFFIX: &str = ".enc";
/// Secret-only suffix for entries created when signing filenames may overlap.
const SECRET_ONLY_SUFFIX: &str = ".sec";
const GCM_IV_BYTES: usize = 12;
const GCM_KEY_BYTES: usize = 32;

/// Encrypted file fallback backend.
///
/// Available on all platforms. Stores secrets as AES-256-GCM encrypted files.
/// Not as secure as OS-native keystores, but provides a portable fallback.
pub struct FileBackend {
    host: Arc<dyn HostPlatform>,
    storage_dir: Option<PathBuf>,
}

/// One operation's view of the secret directory and its relation to the
/// current signing path. Older signing envelopes can outlive that relation.
struct StorageLayout {
    directory: PathBuf,
    signing: SigningOverlap,
    legacy_ownership: LegacyOwnership,
}

/// The relationship between the resolved secret directory and the signing path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SigningOverlap {
    Separate,
    Shared,
    Unresolved,
}

/// Whether legacy `.enc` names need cryptographic ownership classification.
///
/// Configured directories can be current or former signing targets and always
/// require authentication. The implicit default retains metadata-only legacy
/// behavior only when wrapping-key metadata proves that no signing envelope
/// could have been published there; otherwise it has the same ambiguity.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LegacyOwnership {
    /// Wrapping metadata proves this is the historical secret-only namespace.
    SecretOnly,
    /// Active wrapping state can authenticate the two encryption domains.
    Authenticate,
    /// Repair state reserves entries that the ordinary storage key does not
    /// authenticate, because the repair candidate may own their ciphertext.
    Preserve,
}

/// `.enc` names are shared by legacy secrets and signing identities.
#[derive(PartialEq, Eq)]
enum LegacyEntry {
    Missing,
    Secret,
    Reserved,
}

impl StorageLayout {
    /// Encode the caller's ID so it cannot change the entry's parent directory.
    fn entry_path(&self, id: &str, suffix: &str) -> PathBuf {
        let safe_id = hex_encode(id.as_bytes());
        self.directory.join(format!("{safe_id}{suffix}"))
    }
}

impl FileBackend {
    /// Create a new FileBackend using the given host for I/O.
    pub fn new(host: Arc<dyn HostPlatform>) -> Self {
        Self {
            host,
            storage_dir: None,
        }
    }

    /// Construct the file backend using its entry in the resolved configuration.
    ///
    /// The first enabled file entry supplies the secret storage directory;
    /// without one, the ordinary default directory is used. Signing keys have
    /// their own separate storage and are not affected by this setting. This
    /// validates the complete configuration so direct library callers cannot
    /// bypass the invariants enforced by config loading.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when `config` violates a configuration invariant.
    pub fn from_config(
        host: Arc<dyn HostPlatform>,
        config: &crate::types::VaultConfig,
    ) -> Result<Self, VaultError> {
        crate::config::validate_config(config)?;
        let storage_dir = config
            .backends
            .iter()
            .find(|backend| backend.enabled && backend.backend_type == "file")
            .and_then(|backend| backend.path.as_ref())
            .map(PathBuf::from);
        Ok(Self { host, storage_dir })
    }

    fn storage_dir(&self) -> PathBuf {
        self.storage_dir
            .clone()
            .unwrap_or_else(|| self.host.config_dir().join("file"))
    }

    /// Resolve the selected secret directory. An unresolved signing directory
    /// leaves the legacy namespace ambiguous, but the secret store remains usable.
    async fn storage_layout(&self) -> Result<StorageLayout, VaultError> {
        let requested = self.storage_dir();
        let Some(directory) = self.host.canonicalize_path(&requested).await? else {
            if self.storage_dir.is_none() {
                let legacy_ownership =
                    match signing_store::envelope_authentication_state(self.host.as_ref()).await {
                        signing_store::EnvelopeAuthenticationState::ProvenAbsent => {
                            LegacyOwnership::SecretOnly
                        }
                        signing_store::EnvelopeAuthenticationState::ActiveMayExist => {
                            LegacyOwnership::Authenticate
                        }
                        signing_store::EnvelopeAuthenticationState::RepairCandidateMayExist => {
                            LegacyOwnership::Preserve
                        }
                    };
                return Ok(StorageLayout {
                    directory: requested,
                    signing: SigningOverlap::Unresolved,
                    legacy_ownership,
                });
            }
            return Err(VaultError::Filesystem {
                message: format!(
                    "Host cannot resolve aliases for configured file store {}",
                    requested.display()
                ),
                path: requested.display().to_string(),
                permission: "read".to_string(),
                code: Some("ENOTSUP".to_string()),
            });
        };
        let signing_path = signing_store::signing_dir(self.host.as_ref());
        let signing = if self.same_location(&requested, &signing_path) {
            SigningOverlap::Shared
        } else {
            match self.host.canonicalize_path(&signing_path).await {
                Ok(Some(resolved)) if self.same_location(&resolved, &directory) => {
                    SigningOverlap::Shared
                }
                Ok(Some(_)) => SigningOverlap::Separate,
                Ok(None) | Err(_) => SigningOverlap::Unresolved,
            }
        };
        let legacy_ownership =
            match signing_store::envelope_authentication_state(self.host.as_ref()).await {
                signing_store::EnvelopeAuthenticationState::RepairCandidateMayExist => {
                    LegacyOwnership::Preserve
                }
                signing_store::EnvelopeAuthenticationState::ProvenAbsent
                    if self.storage_dir.is_none() && signing != SigningOverlap::Shared =>
                {
                    LegacyOwnership::SecretOnly
                }
                signing_store::EnvelopeAuthenticationState::ProvenAbsent
                | signing_store::EnvelopeAuthenticationState::ActiveMayExist => {
                    LegacyOwnership::Authenticate
                }
            };
        Ok(StorageLayout {
            // Preserve default-path spelling in ordinary filesystem diagnostics.
            directory: if self.storage_dir.is_some() || signing == SigningOverlap::Shared {
                directory
            } else {
                requested
            },
            signing,
            legacy_ownership,
        })
    }

    /// Prefer the secret-only entry even after a signing alias moves away. In
    /// a shared namespace, a legacy entry belongs to this store only if its
    /// ciphertext authenticates with the secret store's own key.
    async fn entry_path(&self, id: &str) -> Result<PathBuf, VaultError> {
        let layout = self.storage_layout().await?;
        self.select_entry(&layout, id).await
    }

    /// Select the existing entry, or the safe filename for the next write.
    async fn select_entry(&self, layout: &StorageLayout, id: &str) -> Result<PathBuf, VaultError> {
        let isolated = layout.entry_path(id, SECRET_ONLY_SUFFIX);
        self.ensure_unaliased(&isolated).await?;
        if self.host.file_exists(&isolated).await? {
            return Ok(isolated);
        }
        let legacy = layout.entry_path(id, SECRET_SUFFIX);
        // Proven signing-state absence lets the implicit default retain the
        // established filename without reading ordinary secret ciphertext.
        if layout.legacy_ownership == LegacyOwnership::SecretOnly {
            self.ensure_unaliased(&legacy).await?;
            return Ok(legacy);
        }
        match self.legacy_entry(&legacy, layout).await? {
            LegacyEntry::Secret => Ok(legacy),
            LegacyEntry::Missing if layout.signing == SigningOverlap::Separate => Ok(legacy),
            LegacyEntry::Missing | LegacyEntry::Reserved => Ok(isolated),
        }
    }

    /// Resolve ownership with the two encryption domains. An unidentified
    /// envelope in the live signing directory is reserved for signing recovery.
    /// Elsewhere it retains the ordinary file store's corruption and repair semantics.
    async fn legacy_entry(
        &self,
        path: &Path,
        layout: &StorageLayout,
    ) -> Result<LegacyEntry, VaultError> {
        self.ensure_unaliased(path).await?;
        if layout.legacy_ownership == LegacyOwnership::SecretOnly {
            return Ok(if self.host.file_exists(path).await? {
                LegacyEntry::Secret
            } else {
                LegacyEntry::Missing
            });
        }
        let Some(data) = self.read_if_present(path).await? else {
            return Ok(LegacyEntry::Missing);
        };
        self.classify_legacy(path, &data, layout).await
    }

    /// Classify the bytes of an existing established-name entry.
    async fn classify_legacy(
        &self,
        path: &Path,
        data: &[u8],
        layout: &StorageLayout,
    ) -> Result<LegacyEntry, VaultError> {
        let envelope = std::str::from_utf8(data)
            .ok()
            .and_then(|envelope| Some((envelope, EncryptedEntry::parse(envelope).ok()?)));
        if layout.legacy_ownership != LegacyOwnership::Preserve
            && layout.signing != SigningOverlap::Shared
        {
            // Outside the live signing directory, and with no repair pending,
            // only a positive signing-domain proof reserves the name. That
            // proof never decrypts secret ciphertext, so classifying a healthy
            // store does not materialize every secret's plaintext; only when
            // the signing wrapping key is unreadable does the fallback below
            // decrypt the entry under the store's own key. A former signing
            // target can still hold identities that become active again if
            // the alias is restored; authenticate without creating or
            // repairing key state during a secret operation.
            let Some((envelope, entry)) = envelope else {
                return Ok(LegacyEntry::Secret);
            };
            return match signing_store::authenticates_envelope(self.host.as_ref(), envelope).await {
                Ok(true) => Ok(LegacyEntry::Reserved),
                Ok(false) => Ok(LegacyEntry::Secret),
                // An unreadable signing wrapping key must not block healthy
                // secrets: authenticating under the store's own key still
                // proves ownership. Otherwise the signing error stands.
                Err(error) => match self.authenticates_as_secret(path, &entry).await {
                    Ok(true) => Ok(LegacyEntry::Secret),
                    _ => Err(error),
                },
            };
        }
        // In the shared directory, or while a repair candidate may own the
        // ciphertext, only authentication with the secret store's own key
        // proves the entry is a secret.
        if let Some((_, entry)) = envelope
            && self.authenticates_as_secret(path, &entry).await?
        {
            return Ok(LegacyEntry::Secret);
        }
        Ok(LegacyEntry::Reserved)
    }

    /// Whether `entry` authenticates under the existing key beside `path`.
    /// Never creates or repairs key state.
    async fn authenticates_as_secret(
        &self,
        path: &Path,
        entry: &EncryptedEntry,
    ) -> Result<bool, VaultError> {
        let key_path = path.with_file_name(KEY_FILE);
        if self.ensure_unaliased(&key_path).await.is_err() {
            return Ok(false);
        }
        // Settled read: a concurrent first writer may be publishing the key.
        let Some(key) = persistent_key::read_if_present(self.host.as_ref(), &key_path).await?
        else {
            return Ok(false);
        };
        let key = Zeroizing::new(key);
        Ok(entry.decrypt(&key).is_ok())
    }

    /// Verify that an override can be resolved before creating its directory.
    /// Store then resolves the layout again once that directory exists.
    async fn ensure_storage_dir(&self) -> Result<(), VaultError> {
        let directory = if self.storage_dir.is_some() {
            self.storage_layout().await?.directory
        } else {
            self.storage_dir()
        };
        let sentinel = directory.join(".keep");
        if !self.host.file_exists(&sentinel).await.unwrap_or(false) {
            // Write a sentinel file, which forces the host to create parent
            // dirs. Publishing by rename replaces a dangling link instead of
            // creating its target.
            self.publish_file(&sentinel, b"").await?;
        }
        Ok(())
    }

    /// Open the encryption key beside a write's entry, creating it, or
    /// repairing malformed key material, only while no sealed record depends
    /// on it. Publication is single-winner and never replaces an existing
    /// key, so overlapping first writers all seal under the same key.
    async fn open_key_for_store(
        &self,
        layout: &StorageLayout,
        entry_path: &Path,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let key_path = entry_path.with_file_name(KEY_FILE);
        let repair_path = entry_path.with_file_name(KEY_REPAIR_FILE);
        self.ensure_unaliased(&key_path).await?;
        self.ensure_unaliased(&repair_path).await?;
        // The TypeScript library seals its signing identities under this same
        // master key, in `signing-keys/` beside the secret entries.
        let ts_signing_dir = layout.directory.join(TS_SIGNING_DIR);
        let classifier = StoreOwnership { backend: self };
        let key = open_key_for_write_unless_sealed(
            self.host.as_ref(),
            &key_path,
            &repair_path,
            Publication::Ordinary,
            SealedRecords {
                files: &[],
                dirs: &[
                    // `.enc` is shared with signing identities when this
                    // directory is, or was, the signing directory. Only an
                    // entry proven to be a signing identity, or one that is
                    // not an envelope at all, is not sealed under this key.
                    SealedDir {
                        path: &layout.directory,
                        suffixes: &[SECRET_SUFFIX, SECRET_ONLY_SUFFIX],
                        foreign: Some(&classifier),
                    },
                    SealedDir {
                        path: &ts_signing_dir,
                        suffixes: &[SECRET_SUFFIX],
                        foreign: None,
                    },
                ],
            },
        )
        .await?;
        // A concurrent publisher's key is read rather than replaced. Confirm
        // that what was read is still the store's own regular entry.
        self.ensure_unaliased(&key_path).await?;
        Ok(key)
    }

    /// Read the existing key beside an entry. Reading never creates or
    /// repairs key material, which would orphan the entry being read.
    async fn read_store_key(&self, entry_path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let key_path = entry_path.with_file_name(KEY_FILE);
        self.ensure_unaliased(&key_path).await?;
        read_key(self.host.as_ref(), &key_path).await
    }

    /// Refuse an entry whose final component resolves somewhere else.
    ///
    /// A writer of a configured directory could otherwise plant a link that
    /// makes this backend read or replace files outside that directory, such
    /// as signing identities in the config directory. A missing path resolves
    /// to itself. Hosts that cannot resolve aliases skip this check; they
    /// already cannot use configured directories, and entry writes are still
    /// published by rename, which replaces a link rather than its target.
    async fn ensure_unaliased(&self, path: &Path) -> Result<(), VaultError> {
        ensure_unaliased_entry(self.host.as_ref(), path).await
    }

    /// Whether two spellings name the same location on this host.
    fn same_location(&self, a: &Path, b: &Path) -> bool {
        same_location(self.host.as_ref(), a, b)
    }

    /// Publish a complete file by renaming a private sibling over `path`.
    /// The rename replaces whatever directory entry was there, including a
    /// symbolic or hard link, instead of writing through it.
    async fn publish_file(&self, path: &Path, content: &[u8]) -> Result<(), VaultError> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|e| VaultError::Other(format!("Failed to generate file name: {e}")))?;
        // A short dotted name stays within the entry's path budget and can
        // never be mistaken for a key, entry, or sentinel.
        let temp = path.with_file_name(format!(".{}.t", hex_encode(&nonce)));
        let published = match self.host.write_file(&temp, content, 0o600).await {
            Ok(()) => self.host.rename_file(&temp, path).await,
            Err(error) => Err(error),
        };
        if published.is_err() {
            let _ = self.host.delete_file(&temp).await;
        }
        published
    }

    /// An existence probe can establish absence. If it fails, the original
    /// read error remains the most relevant diagnostic.
    async fn read_if_present(&self, path: &Path) -> Result<Option<Vec<u8>>, VaultError> {
        match self.host.read_file(path).await {
            Ok(data) => Ok(Some(data)),
            Err(read_err) => match self.host.file_exists(path).await {
                Ok(false) => Ok(None),
                Ok(true) | Err(_) => Err(read_err),
            },
        }
    }
}

/// Refuse an entry whose final component resolves somewhere else. See
/// [`FileBackend::ensure_unaliased`]; shared with ownership probes that run
/// without a backend.
pub(crate) async fn ensure_unaliased_entry(
    host: &dyn HostPlatform,
    path: &Path,
) -> Result<(), VaultError> {
    let Some(resolved) = host.canonicalize_path(path).await? else {
        return Ok(());
    };
    if same_location(host, &resolved, path) {
        return Ok(());
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(unaliased_entry_error(path));
    };
    match host.canonicalize_path(parent).await? {
        Some(parent) if same_location(host, &parent.join(name), &resolved) => Ok(()),
        _ => Err(unaliased_entry_error(path)),
    }
}

/// Whether two spellings name the same location on this host.
///
/// Windows file systems ignore ASCII case and accept either separator,
/// and wasm32 joins with `/` under a backslash-spelled config directory,
/// so one directory can be spelled `C:\cfg\signing`, `C:\cfg/signing`,
/// or `c:/CFG/signing`. Other platforms compare paths exactly.
fn same_location(host: &dyn HostPlatform, a: &Path, b: &Path) -> bool {
    if host.platform() != Platform::Windows {
        return a == b;
    }
    let fold = |path: &Path| path.to_string_lossy().replace('\\', "/");
    fold(a).eq_ignore_ascii_case(&fold(b))
}

/// A file store entry that is a link to another location is never followed.
fn unaliased_entry_error(path: &Path) -> VaultError {
    VaultError::Filesystem {
        message: format!(
            "Refusing to use file store entry {}: it is not a regular file in the store directory",
            path.display()
        ),
        path: path.display().to_string(),
        permission: "read".to_string(),
        code: Some("ELOOP".to_string()),
    }
}

/// Excludes, from the records that depend on the store's key while that key
/// is missing or malformed, only established-name entries proven to be
/// signing identities: they authenticate under the seal key derived from
/// `.keys.wrap` or its `.keys.wrap.r` repair candidate. The store's ownership
/// classifier cannot be used here: it reserves any entry that does not
/// authenticate under the store's own key wherever signing may share the
/// name, and while that key is missing or malformed nothing authenticates,
/// so every real secret would be excluded and the key silently replaced. Any
/// error, or a missing wrapping key, counts the entry as a record.
struct StoreOwnership<'a> {
    backend: &'a FileBackend,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ForeignRecords for StoreOwnership<'_> {
    async fn owns(&self, host: &dyn HostPlatform, path: &Path) -> bool {
        if !path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(SECRET_SUFFIX))
        {
            return false;
        }
        if self.backend.ensure_unaliased(path).await.is_err() {
            return false;
        }
        let Ok(Some(data)) = persistent_key::read_if_present(host, path).await else {
            return false;
        };
        let Ok(envelope) = std::str::from_utf8(&data) else {
            return false;
        };
        matches!(
            signing_store::authenticates_envelope(host, envelope).await,
            Ok(true)
        ) || matches!(
            signing_store::authenticates_repair_envelope(host, envelope).await,
            Ok(true)
        )
    }
}

/// Determine whether an ambiguous established-name envelope belongs to the
/// file-secret domain. Signing enrollment uses this proof before selecting a
/// different filename; malformed or unreadable state is never treated as a
/// secret merely because signing authentication failed.
pub(crate) async fn authenticates_secret_envelope(
    host: &dyn HostPlatform,
    path: &Path,
    envelope: &str,
) -> Result<bool, VaultError> {
    let Ok(entry) = EncryptedEntry::parse(envelope) else {
        return Ok(false);
    };
    let key_path = path.with_file_name(KEY_FILE);
    // A linked key cannot prove the entry belongs to this directory's store.
    if ensure_unaliased_entry(host, &key_path).await.is_err() {
        return Ok(false);
    }
    // Settled read: a concurrent first writer may be publishing the key.
    let Some(key) = persistent_key::read_if_present(host, &key_path).await? else {
        return Ok(false);
    };
    let key = Zeroizing::new(key);
    if key.len() != GCM_KEY_BYTES {
        return Ok(false);
    }
    Ok(entry.decrypt(&key).is_ok())
}

fn encrypt_gcm(key: &[u8], plaintext: &str) -> Result<String, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Other(format!("Invalid key: {e}")))?;

    let mut iv = [0u8; GCM_IV_BYTES];
    getrandom::fill(&mut iv)
        .map_err(|e| VaultError::Other(format!("Failed to generate IV: {e}")))?;
    let nonce = Nonce::from_slice(&iv);

    let ciphertext_with_tag = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| VaultError::Other(format!("Encryption failed: {e}")))?;

    // aes-gcm appends the 16-byte auth tag to the ciphertext
    let tag_start = ciphertext_with_tag.len() - 16;
    let ciphertext = &ciphertext_with_tag[..tag_start];
    let auth_tag = &ciphertext_with_tag[tag_start..];

    Ok(format!(
        "{}:{}:{}",
        Base64::encode_string(&iv),
        Base64::encode_string(auth_tag),
        Base64::encode_string(ciphertext),
    ))
}

/// A structurally valid AES-GCM envelope with the tag appended for `aes-gcm`.
/// Format validation needs no keys and does not establish ownership.
struct EncryptedEntry {
    iv: Vec<u8>,
    ciphertext_with_tag: Vec<u8>,
}

impl EncryptedEntry {
    /// Decode and validate the on-disk representation before consulting key state.
    fn parse(encoded: &str) -> Result<Self, VaultError> {
        let mut parts = encoded.split(':');
        let (Some(iv), Some(auth_tag), Some(ciphertext), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VaultError::Other(
                "Invalid encrypted file format: expected iv:authTag:ciphertext".to_string(),
            ));
        };

        let iv = Base64::decode_vec(iv)
            .map_err(|e| VaultError::Other(format!("Invalid IV base64: {e}")))?;
        if iv.len() != GCM_IV_BYTES {
            return Err(VaultError::Other(format!(
                "AES-GCM IV must be {} bytes, got {}",
                GCM_IV_BYTES,
                iv.len()
            )));
        }
        let auth_tag = Base64::decode_vec(auth_tag)
            .map_err(|e| VaultError::Other(format!("Invalid auth tag base64: {e}")))?;
        if auth_tag.len() != 16 {
            return Err(VaultError::Other(format!(
                "AES-GCM auth tag must be 16 bytes, got {}",
                auth_tag.len()
            )));
        }
        let mut ciphertext_with_tag = Base64::decode_vec(ciphertext)
            .map_err(|e| VaultError::Other(format!("Invalid ciphertext base64: {e}")))?;
        ciphertext_with_tag.extend_from_slice(&auth_tag);
        Ok(Self {
            iv,
            ciphertext_with_tag,
        })
    }

    /// Authenticate and decrypt, clearing plaintext even for ownership probes
    /// that only use the authentication result.
    fn decrypt(&self, key: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| VaultError::Other(format!("Invalid key: {e}")))?;
        cipher
            .decrypt(
                Nonce::from_slice(&self.iv),
                self.ciphertext_with_tag.as_slice(),
            )
            .map(Zeroizing::new)
            .map_err(|e| VaultError::Other(format!("Decryption failed: {e}")))
    }
}

/// Decrypt an entry after validating its envelope.
fn decrypt_gcm(key: &[u8], encoded: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    EncryptedEntry::parse(encoded)?.decrypt(key)
}

/// Whether `data` is a well-formed `iv:authTag:ciphertext` envelope. Anything
/// else cannot be sealed under any key.
pub(crate) fn is_encrypted_entry(data: &[u8]) -> bool {
    std::str::from_utf8(data).is_ok_and(|encoded| EncryptedEntry::parse(encoded).is_ok())
}

/// Hex-encode bytes (used for safe filenames). `pub(crate)` so the
/// `signing_store` module can reuse it for its own filenames.
pub(crate) fn hex_encode(data: &[u8]) -> String {
    let mut hex = String::with_capacity(data.len() * 2);
    for byte in data {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Decode an on-disk filename stem. ASCII validation makes every byte offset
/// a character boundary before the decoder takes pairs of digits.
fn hex_decode(hex: &str) -> Result<Vec<u8>, VaultError> {
    if !hex.is_ascii() {
        return Err(VaultError::Other("Hex string must be ASCII".to_string()));
    }
    if !hex.len().is_multiple_of(2) {
        return Err(VaultError::Other("Invalid hex string length".to_string()));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[i..i + 2], 16)
            .map_err(|e| VaultError::Other(format!("Invalid hex: {e}")))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SecretBackend for FileBackend {
    fn backend_type(&self) -> &str {
        "file"
    }

    fn display_name(&self) -> &str {
        "Encrypted File Store"
    }

    async fn is_available(&self) -> bool {
        self.ensure_storage_dir().await.is_ok()
    }

    async fn store(&self, id: &str, secret: &str) -> Result<(), VaultError> {
        self.ensure_storage_dir().await?;
        let layout = self.storage_layout().await?;
        let entry_path = self.select_entry(&layout, id).await?;
        let key = self.open_key_for_store(&layout, &entry_path).await?;
        let encrypted = encrypt_gcm(&key, secret)?;
        self.publish_file(&entry_path, encrypted.as_bytes()).await
    }

    async fn retrieve(&self, id: &str) -> Result<String, VaultError> {
        let entry_path = self.entry_path(id).await?;
        let data = self
            .read_if_present(&entry_path)
            .await?
            .ok_or_else(|| secret_not_found(id))?;

        // A stored entry is always `iv:authTag:ciphertext` UTF-8 text (see
        // module docs); invalid UTF-8 means the on-disk entry is corrupted,
        // the same class of failure as a bad auth tag below — type it the
        // same way rather than as a generic `Other`.
        let encoded = String::from_utf8(data).map_err(|e| VaultError::Decryption {
            message: format!("Encrypted file is not valid UTF-8: {e}"),
            path: entry_path.display().to_string(),
        })?;

        let key = self.read_store_key(&entry_path).await?;
        let plaintext = decrypt_gcm(&key, &encoded).map_err(|e| VaultError::Decryption {
            message: format!("Failed to decrypt secret: {e}"),
            path: entry_path.display().to_string(),
        })?;
        std::str::from_utf8(&plaintext)
            .map(str::to_owned)
            .map_err(|e| VaultError::Decryption {
                message: format!("Decrypted data is not valid UTF-8: {e}"),
                path: entry_path.display().to_string(),
            })
    }

    async fn delete(&self, id: &str) -> Result<(), VaultError> {
        let layout = self.storage_layout().await?;
        let entry_path = self.select_entry(&layout, id).await?;
        if !self.host.file_exists(&entry_path).await? {
            return Err(secret_not_found(id));
        }
        let legacy = layout.entry_path(id, SECRET_SUFFIX);
        if entry_path != legacy {
            match self.legacy_entry(&legacy, &layout).await? {
                LegacyEntry::Secret => {
                    // A write under the previous layout could leave two versions.
                    // Delete the older copy first so a failed delete preserves the
                    // current value and a successful one cannot expose a stale value.
                    self.host.delete_file(&legacy).await?;
                }
                LegacyEntry::Reserved => {
                    // In the live shared directory, the established name is
                    // reserved for signing by layout, even when its damaged
                    // contents cannot authenticate. It cannot become a stale
                    // secret while that namespace relationship holds.
                    if layout.signing == SigningOverlap::Shared {
                        self.host.delete_file(&entry_path).await?;
                        return Ok(());
                    }
                    let envelope = self
                        .read_if_present(&legacy)
                        .await?
                        .and_then(|data| String::from_utf8(data).ok());
                    let authenticated_signing = if let Some(envelope) = envelope {
                        signing_store::authenticates_envelope(self.host.as_ref(), &envelope).await?
                            || signing_store::authenticates_repair_envelope(
                                self.host.as_ref(),
                                &envelope,
                            )
                            .await?
                    } else {
                        false
                    };
                    if !authenticated_signing {
                        return Err(VaultError::Decryption {
                            message: "Cannot classify older encrypted entry before deletion"
                                .to_string(),
                            path: legacy.display().to_string(),
                        });
                    }
                }
                LegacyEntry::Missing => {}
            }
        }
        self.host.delete_file(&entry_path).await
    }

    async fn exists(&self, id: &str) -> Result<bool, VaultError> {
        let entry_path = self.entry_path(id).await?;
        self.host.file_exists(&entry_path).await
    }
}

/// A missing secret is distinct from an unreadable file or a signing identity.
fn secret_not_found(id: &str) -> VaultError {
    VaultError::SecretNotFound {
        message: format!("Secret not found in file store: {id}"),
    }
}

/// Signing keys are a distinct resource from secrets (see [`SigningBackend`]'s
/// docs): each ML-DSA-87 private key is sealed as its own AES-256-GCM envelope
/// under `<config_dir>/signing/`, with a filename reserved for signing keys.
/// Private material never enters `keys.enc` or `sign_with_key` output. Only
/// signature bytes leave this backend. See the private
/// `crate::backend::signing_store` module for the storage implementation and
/// its HKDF key-derivation rationale.
///
/// [`FileBackend`] deliberately does *not* implement
/// [`PresenceCapableBackend`](super::PresenceCapableBackend)
/// (issue #289 AC6): it is not a touch device, so it must never claim
/// `presence_per_use`. Leaving `as_presence_capable` at its
/// [`SecretBackend`] default (`None`) is what makes
/// [`get_backend_capabilities`](super::get_backend_capabilities) honestly
/// report `presence_per_use: false` for this backend's signing path — a
/// grant minted against it can only ever reflect host-approval, never a
/// backend-enforced fresh touch.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SigningBackend for FileBackend {
    async fn generate_signing_key(
        &self,
        id: &str,
        algorithm: SigningAlgorithm,
    ) -> Result<(), VaultError> {
        signing_store::generate_signing_key(self.host.as_ref(), id, algorithm).await
    }

    async fn get_public_key(&self, id: &str) -> Result<SigningPublicKey, VaultError> {
        signing_store::get_public_key(self.host.as_ref(), id).await
    }

    async fn sign_with_key(&self, id: &str, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        signing_store::sign_with_key(self.host.as_ref(), id, data).await
    }
}

impl FileBackend {
    /// Whether a secret-only entry names a secret. Only a dangling link or
    /// an entry that is gone is omitted. One that exists but cannot be read
    /// (for example, permission denied) is still listed, as the TypeScript
    /// backend lists it, so its retrieval reports the real failure; a
    /// failure to probe its existence propagates.
    async fn secret_only_entry_present(&self, path: &Path) -> Result<bool, VaultError> {
        match self.host.read_file(path).await {
            Ok(_) => Ok(true),
            Err(VaultError::Filesystem {
                code: Some(code), ..
            }) if code == "ENOENT" => Ok(false),
            Err(_) => self.host.file_exists(path).await,
        }
    }

    /// Whether a listed established-name entry is a secret. Listing is
    /// best-effort per entry: an entry that disappears or cannot be read
    /// during traversal is skipped instead of failing the whole listing.
    async fn lists_legacy_entry(&self, filename: &str, layout: &StorageLayout) -> bool {
        if layout.legacy_ownership == LegacyOwnership::SecretOnly {
            return true;
        }
        let path = layout.directory.join(filename);
        let Ok(data) = self.host.read_file(&path).await else {
            return false;
        };
        // An entry whose ownership cannot be decided, for example because
        // the signing wrapping key is unreadable, stays reserved: listing
        // omits it, while store and delete still fail closed.
        matches!(
            self.classify_legacy(&path, &data, layout).await,
            Ok(LegacyEntry::Secret)
        )
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ListableBackend for FileBackend {
    async fn list(&self) -> Result<Vec<String>, VaultError> {
        let layout = self.storage_layout().await?;
        let mut filenames = self.host.list_dir(&layout.directory).await?;
        // The unambiguous entry has priority for IDs represented by both formats.
        filenames.sort_by_key(|filename| !filename.ends_with(SECRET_ONLY_SUFFIX));
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        for filename in &filenames {
            let legacy = filename.ends_with(SECRET_SUFFIX);
            let path = layout.directory.join(filename);
            if let Some(hex_name) = filename
                .strip_suffix(SECRET_ONLY_SUFFIX)
                .or_else(|| filename.strip_suffix(SECRET_SUFFIX))
                && let Ok(bytes) = hex_decode(hex_name)
                && let Ok(name) = String::from_utf8(bytes)
                && !seen.contains(&name)
                && self.ensure_unaliased(&path).await.is_ok()
                // A dangling link resolves to itself and is an occupied
                // directory entry; established entries are read below.
                && (legacy || self.secret_only_entry_present(&path).await?)
                && (!legacy || self.lists_legacy_entry(filename, &layout).await)
            {
                seen.insert(name.clone());
                names.push(name);
            }
        }
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let encrypted = encrypt_gcm(&key, "hello secret").unwrap();
        let decrypted = decrypt_gcm(&key, &encrypted).unwrap();
        assert_eq!(decrypted.as_slice(), b"hello secret");
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let mut key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        getrandom::fill(&mut key1).unwrap();
        getrandom::fill(&mut key2).unwrap();
        let encrypted = encrypt_gcm(&key1, "secret").unwrap();
        assert!(decrypt_gcm(&key2, &encrypted).is_err());
    }

    #[test]
    fn decrypt_invalid_format_fails() {
        let key = [0u8; 32];
        assert!(decrypt_gcm(&key, "not:enough").is_err());
        assert!(decrypt_gcm(&key, "single").is_err());
    }

    #[test]
    fn decrypt_rejects_wrong_iv_length() {
        let key = [0u8; 32];
        // IV too short (base64 of 4 bytes instead of 12)
        let short_iv = Base64::encode_string(&[0u8; 4]);
        let tag = Base64::encode_string(&[0u8; 16]);
        let ct = Base64::encode_string(b"data");
        let encoded = format!("{short_iv}:{tag}:{ct}");
        let err = decrypt_gcm(&key, &encoded).unwrap_err();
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
        let err = decrypt_gcm(&key, &encoded).unwrap_err();
        assert!(err.to_string().contains("auth tag must be 16 bytes"));
    }

    #[test]
    fn hex_round_trip() {
        let data = b"hello-world";
        let encoded = hex_encode(data);
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn hex_encode_matches_expected() {
        assert_eq!(hex_encode(b"abc"), "616263");
    }

    use crate::backend::{ExecOptions, ExecOutput, Platform};
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    /// Test double for `HostPlatform` that can simulate permission failures
    /// distinct from "file does not exist": paths added to `deny_read` /
    /// `deny_delete` still exist (so `file_exists` returns `true`) but their
    /// read/delete calls fail with a `VaultError::Filesystem`, mirroring what
    /// the real `NativeHostPlatform` produces for EACCES/EPERM. `deny_exists`
    /// separately simulates the exists-probe itself failing (e.g. EACCES
    /// stat'ing a parent directory).
    struct TestHost {
        files: Mutex<HashMap<PathBuf, Vec<u8>>>,
        first_use: Option<tokio::sync::Barrier>,
        config_dir: PathBuf,
        supports_canonicalize: Mutex<bool>,
        deny_read: Mutex<HashSet<PathBuf>>,
        deny_delete: Mutex<HashSet<PathBuf>>,
        deny_exists: Mutex<HashSet<PathBuf>>,
        deny_list: Mutex<HashSet<PathBuf>>,
        deny_canonicalize: Mutex<HashSet<PathBuf>>,
        /// Listed entries whose link target is missing, as a dangling link is.
        dangling: Mutex<HashSet<PathBuf>>,
        platform: Platform,
        /// Links and junctions: a path that resolves somewhere else.
        aliases: Mutex<HashMap<PathBuf, PathBuf>>,
    }

    #[async_trait::async_trait]
    impl HostPlatform for TestHost {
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
            if self.dangling.lock().unwrap().contains(path) {
                // As the real hosts report reading through a dangling link.
                return Err(VaultError::Filesystem {
                    message: format!("Not found: {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: Some("ENOENT".to_string()),
                });
            }
            if self.deny_read.lock().unwrap().contains(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied reading {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                });
            }
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| VaultError::Other(format!("Not found: {}", path.display())))
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<(), VaultError> {
            self.files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), content.to_vec());
            Ok(())
        }
        async fn write_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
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
            if self.deny_exists.lock().unwrap().contains(path) {
                // `permission` stays within VaultError::Filesystem's
                // documented "read"/"write" contract; the message text (not
                // a synthetic permission value) is what distinguishes this
                // from a `read_file` failure in tests.
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied checking existence of {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                });
            }
            // Like the real hosts, a dangling link is an occupied
            // directory entry even though its target is missing.
            if self.dangling.lock().unwrap().contains(path) {
                return Ok(true);
            }
            let exists = self.files.lock().unwrap().contains_key(path);
            if !exists
                && path.file_name().is_some_and(|name| name == KEY_FILE)
                && let Some(gate) = &self.first_use
            {
                gate.wait().await;
            }
            Ok(exists)
        }

        async fn canonicalize_path(&self, path: &Path) -> Result<Option<PathBuf>, VaultError> {
            if !*self.supports_canonicalize.lock().unwrap() {
                return Ok(None);
            }
            if self.deny_canonicalize.lock().unwrap().contains(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied resolving {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                });
            }
            let resolved = self
                .aliases
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .unwrap_or_else(|| path.to_path_buf());
            if self.platform == Platform::Windows {
                // As the wasm bridge reports a Windows host's `realpath`.
                return Ok(Some(PathBuf::from(
                    resolved.to_string_lossy().replace('\\', "/"),
                )));
            }
            Ok(Some(resolved))
        }
        async fn delete_file(&self, path: &Path) -> Result<(), VaultError> {
            if self.deny_delete.lock().unwrap().contains(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied deleting {}", path.display()),
                    path: path.display().to_string(),
                    permission: "write".to_string(),
                    code: None,
                });
            }
            self.files
                .lock()
                .unwrap()
                .remove(path)
                .ok_or_else(|| VaultError::Other(format!("Not found: {}", path.display())))?;
            Ok(())
        }
        async fn list_dir(&self, path: &Path) -> Result<Vec<String>, VaultError> {
            if self.deny_list.lock().unwrap().contains(path) {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied listing {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                });
            }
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
            self.platform
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    fn make_test_host() -> Arc<TestHost> {
        make_host_on(Platform::Linux, "/test/config")
    }

    fn make_host_on(platform: Platform, config_dir: &str) -> Arc<TestHost> {
        Arc::new(test_host_on(platform, config_dir, None))
    }

    fn test_host(first_use: Option<tokio::sync::Barrier>) -> TestHost {
        test_host_on(Platform::Linux, "/test/config", first_use)
    }

    fn test_host_on(
        platform: Platform,
        config_dir: &str,
        first_use: Option<tokio::sync::Barrier>,
    ) -> TestHost {
        TestHost {
            first_use,
            platform,
            aliases: Mutex::new(HashMap::new()),
            files: Mutex::new(HashMap::new()),
            config_dir: PathBuf::from(config_dir),
            supports_canonicalize: Mutex::new(true),
            deny_read: Mutex::new(HashSet::new()),
            deny_delete: Mutex::new(HashSet::new()),
            deny_exists: Mutex::new(HashSet::new()),
            deny_list: Mutex::new(HashSet::new()),
            deny_canonicalize: Mutex::new(HashSet::new()),
            dangling: Mutex::new(HashSet::new()),
        }
    }

    #[tokio::test]
    async fn overlapping_first_writes_remain_readable_after_reopen() {
        let host = Arc::new(test_host(Some(tokio::sync::Barrier::new(2))));
        let first = FileBackend::new(host.clone());
        let second = FileBackend::new(host.clone());
        let (one, two) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(first.store("first", "one"), second.store("second", "two"))
        })
        .await
        .unwrap();
        one.unwrap();
        two.unwrap();

        let reopened = FileBackend::new(host.clone());
        assert_eq!(reopened.retrieve("first").await.unwrap(), "one");
        assert_eq!(reopened.retrieve("second").await.unwrap(), "two");
    }

    #[tokio::test]
    async fn reading_existing_record_does_not_replace_missing_master_key() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("record", "secret").await.unwrap();
        let path = backend.storage_dir().join(KEY_FILE);
        host.delete_file(&path).await.unwrap();

        assert!(matches!(backend.retrieve("record").await,
            Err(VaultError::Decryption { message, .. }) if message.contains("Missing key material")));
        assert!(!host.file_exists(&path).await.unwrap());
    }

    /// A malformed master key cannot decrypt existing records, but a new
    /// write is allowed to repair an otherwise unusable store. The write and
    /// a subsequently reopened backend must agree on the replacement key.
    #[tokio::test]
    async fn writing_repairs_malformed_master_key_for_reopened_store() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        let key_path = backend.storage_dir().join(KEY_FILE);
        host.files
            .lock()
            .unwrap()
            .insert(key_path, vec![0; GCM_KEY_BYTES - 1]);

        backend.store("record", "secret").await.unwrap();

        let reopened = FileBackend::new(host);
        assert_eq!(reopened.retrieve("record").await.unwrap(), "secret");
    }

    /// Existing records are sealed under the current master key. A write must
    /// not replace a malformed key underneath them, which would make every
    /// one of them permanently undecryptable.
    #[tokio::test]
    async fn writing_refuses_to_replace_a_malformed_master_key_under_existing_records() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("record", "secret").await.unwrap();
        let key_path = backend.storage_dir().join(KEY_FILE);
        let malformed = vec![7; GCM_KEY_BYTES - 1];
        host.files
            .lock()
            .unwrap()
            .insert(key_path.clone(), malformed.clone());

        let err = backend.store("another", "value").await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, path }
                if message.contains("expected 32 bytes")
                    && message.contains("sealed records depend on it")
                    && *path == key_path.display().to_string()),
            "{err:?}"
        );
        assert_eq!(host.read_file(&key_path).await.unwrap(), malformed);
        assert!(!backend.exists("another").await.unwrap());
        assert!(
            !host
                .file_exists(&backend.storage_dir().join(KEY_REPAIR_FILE))
                .await
                .unwrap()
        );
    }

    /// A missing master key is no different: a fresh key cannot open the
    /// records already sealed under the lost one, so a write must not create
    /// it while any record (including a TS signing identity) exists.
    #[tokio::test]
    async fn writing_refuses_to_recreate_a_missing_master_key_under_existing_records() {
        // A record sealed under the lost key: well formed, but no key at hand
        // authenticates it.
        let mut lost = [0u8; GCM_KEY_BYTES];
        getrandom::fill(&mut lost).unwrap();
        let sealed = encrypt_gcm(&lost, "sealed").unwrap().into_bytes();
        for record in [
            "existing.enc",
            "existing.sec",
            "signing-keys/identity.pem.enc",
        ] {
            let host = make_test_host();
            let backend = FileBackend::new(host.clone());
            host.files
                .lock()
                .unwrap()
                .insert(backend.storage_dir().join(record), sealed.clone());
            let key_path = backend.storage_dir().join(KEY_FILE);

            let err = backend.store("another", "value").await.unwrap_err();
            assert!(
                matches!(&err, VaultError::Decryption { message, .. }
                if message.contains("Missing key material")
                    && message.contains("Refusing to create a new key")
                    && message.contains("to abandon them, delete the records sealed under it")
                    && message.contains(
                        &backend.storage_dir().join("signing-keys").join("*.enc").display().to_string()
                    )),
                "{err:?}"
            );
            assert!(!host.file_exists(&key_path).await.unwrap());
            assert!(!backend.exists("another").await.unwrap());
        }

        // A first store into an empty directory still creates the key.
        let backend = FileBackend::new(make_test_host());
        backend.store("first", "value").await.unwrap();
        assert_eq!(backend.retrieve("first").await.unwrap(), "value");
    }

    /// A directory that cannot be listed may hold records, so it must never
    /// be treated as empty when deciding whether a key may be repaired.
    #[tokio::test]
    async fn an_unlistable_record_directory_fails_closed() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        let key_path = backend.storage_dir().join(KEY_FILE);
        let malformed = vec![9; GCM_KEY_BYTES - 1];
        host.files
            .lock()
            .unwrap()
            .insert(key_path.clone(), malformed.clone());
        host.deny_list.lock().unwrap().insert(backend.storage_dir());

        let err = backend.store("record", "secret").await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, .. }
                if message.contains("could not be listed")),
            "{err:?}"
        );
        assert_eq!(host.read_file(&key_path).await.unwrap(), malformed);
    }

    /// A public constructor must preserve the same nonblank configured-path
    /// invariant as config loading, because library callers can construct a
    /// [`VaultConfig`] directly without passing through the parser.
    #[test]
    fn from_config_rejects_blank_file_storage_paths() {
        for invalid_path in ["", " \t "] {
            let host = make_test_host();
            let mut config = crate::config::default_config();
            config.backends[0].path = Some(invalid_path.to_string());

            match FileBackend::from_config(host, &config) {
                Ok(_) => panic!("blank configured file path must be rejected"),
                Err(error) => assert_eq!(
                    error.to_string(),
                    "backends[0].path must be a non-empty string"
                ),
            }
        }
    }

    #[tokio::test]
    async fn file_backend_store_and_retrieve() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        backend.store("my-key", "my-secret").await.unwrap();

        assert!(backend.exists("my-key").await.unwrap());
        assert!(!backend.exists("other-key").await.unwrap());

        let retrieved = backend.retrieve("my-key").await.unwrap();
        assert_eq!(retrieved, "my-secret");
    }

    #[tokio::test]
    async fn file_backend_retrieve_missing_returns_error() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        let result = backend.retrieve("nonexistent").await;
        assert!(result.is_err());
    }

    // Regression tests for issue #134: FileBackend collapsed distinct failure
    // modes into wrong or unstructured errors.

    /// AC1: `retrieve` must map only a genuine "entry does not exist" to
    /// `SecretNotFound`.
    #[tokio::test]
    async fn retrieve_missing_file_returns_secret_not_found() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        let err = backend.retrieve("nonexistent").await.unwrap_err();
        assert!(
            matches!(err, VaultError::SecretNotFound { .. }),
            "expected SecretNotFound, got {err:?}"
        );
    }

    /// AC1: a read failure on an entry that *does* exist (e.g. EACCES/EPERM,
    /// surfaced by the host as `VaultError::Filesystem`) must propagate
    /// unchanged rather than being misreported as `SecretNotFound`.
    #[tokio::test]
    async fn retrieve_permission_denied_returns_filesystem_not_secret_not_found() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("locked-secret", "value").await.unwrap();
        let entry_path = backend.entry_path("locked-secret").await.unwrap();
        host.deny_read.lock().unwrap().insert(entry_path.clone());

        let err = backend.retrieve("locked-secret").await.unwrap_err();
        match err {
            VaultError::Filesystem {
                path, permission, ..
            } => {
                assert_eq!(path, entry_path.display().to_string());
                assert_eq!(permission, "read");
            }
            other => panic!("expected VaultError::Filesystem, got {other:?}"),
        }
    }

    /// The implicit default directory is an ordinary secret namespace when
    /// it does not alias signing storage. Presence checks need only filename
    /// metadata, so unreadable ciphertext must not turn an existing secret
    /// into an operational failure.
    #[tokio::test]
    async fn exists_does_not_read_ordinary_default_legacy_entry() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("unreadable", "value").await.unwrap();
        let entry = backend.storage_dir().join("756e7265616461626c65.enc");
        host.deny_read.lock().unwrap().insert(entry);

        assert!(backend.exists("unreadable").await.unwrap());
    }

    /// Listing an ordinary default store is a directory-metadata operation;
    /// one unreadable ciphertext file must not hide every stored identifier.
    #[tokio::test]
    async fn list_does_not_read_ordinary_default_legacy_entry() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("unreadable", "value").await.unwrap();
        let entry = backend.storage_dir().join("756e7265616461626c65.enc");
        host.deny_read.lock().unwrap().insert(entry);

        assert_eq!(backend.list().await.unwrap(), ["unreadable"]);
    }

    /// Deletion depends on write access to the parent directory, not read
    /// access to ciphertext. Preserve that recovery path for unreadable
    /// legacy entries in the ordinary default store.
    #[tokio::test]
    async fn delete_does_not_read_ordinary_default_legacy_entry() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("unreadable", "value").await.unwrap();
        let entry = backend.storage_dir().join("756e7265616461626c65.enc");
        host.deny_read.lock().unwrap().insert(entry.clone());

        backend.delete("unreadable").await.unwrap();
        assert!(!host.file_exists(&entry).await.unwrap());
    }

    /// Replacing an ordinary default-store entry requires write permission,
    /// but does not require reading the ciphertext being superseded.
    #[tokio::test]
    async fn store_does_not_read_ordinary_default_legacy_entry() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("unreadable", "old").await.unwrap();
        let entry = backend.storage_dir().join("756e7265616461626c65.enc");
        host.deny_read.lock().unwrap().insert(entry.clone());

        backend.store("unreadable", "new").await.unwrap();
        host.deny_read.lock().unwrap().remove(&entry);
        assert_eq!(backend.retrieve("unreadable").await.unwrap(), "new");
    }

    /// Regression test for PR #135 review feedback: when the read fails AND
    /// the follow-up exists-probe used to disambiguate "missing" from
    /// "unreadable" *also* fails, the probe's own failure must not replace
    /// the original read failure. The read failure is the definitive signal
    /// for what `retrieve()` actually attempted; the probe is only a
    /// best-effort disambiguation step and its failure carries no more
    /// information than "we couldn't disambiguate."
    #[tokio::test]
    async fn retrieve_read_failure_survives_exists_probe_failure() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("probe-fails", "value").await.unwrap();
        let entry_path = backend.entry_path("probe-fails").await.unwrap();
        host.deny_read.lock().unwrap().insert(entry_path.clone());
        host.deny_exists.lock().unwrap().insert(entry_path.clone());

        let err = backend.retrieve("probe-fails").await.unwrap_err();
        match err {
            // `permission` is "read" on both the read failure and the
            // exists-probe failure (both are legitimately read-adjacent
            // operations), so the message text — not `permission` — is what
            // distinguishes which one surfaced.
            VaultError::Filesystem { message, .. } => {
                assert!(
                    message.contains("reading") && !message.contains("checking existence"),
                    "must surface the original read failure ('reading ...'), not the exists-probe failure ('checking existence ...'); got: {message}"
                );
            }
            other => panic!("expected the original read Filesystem error, got {other:?}"),
        }
    }

    /// Regression test for PR #135 review feedback: write-time key opening has
    /// the identical read-failure / exists-probe-failure pattern as
    /// `retrieve()` — a failing exists-probe must not mask the original
    /// failure to read an existing key file.
    #[tokio::test]
    async fn open_key_for_write_read_failure_survives_exists_probe_failure() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        let key_path = backend.storage_dir().join(KEY_FILE);
        // Seed a key file so read_file() has something to fail on, then deny
        // both the read and the follow-up exists-probe.
        host.files
            .lock()
            .unwrap()
            .insert(key_path.clone(), vec![0u8; GCM_KEY_BYTES]);
        host.deny_read.lock().unwrap().insert(key_path.clone());
        host.deny_exists.lock().unwrap().insert(key_path.clone());

        let layout = backend.storage_layout().await.unwrap();
        let entry_path = backend.select_entry(&layout, "probe-fails").await.unwrap();
        let err = backend
            .open_key_for_store(&layout, &entry_path)
            .await
            .unwrap_err();
        match err {
            VaultError::Filesystem { message, .. } => {
                assert!(
                    message.contains("reading") && !message.contains("checking existence"),
                    "must surface the original read failure ('reading ...'), not the exists-probe failure ('checking existence ...'); got: {message}"
                );
            }
            other => panic!("expected the original read Filesystem error, got {other:?}"),
        }
    }

    /// AC2: `delete` must propagate the host's `VaultError::Filesystem`
    /// instead of re-wrapping it as `VaultError::Other`, losing its fields.
    #[tokio::test]
    async fn delete_permission_denied_returns_filesystem() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("locked-delete", "value").await.unwrap();
        let entry_path = backend.entry_path("locked-delete").await.unwrap();
        host.deny_delete.lock().unwrap().insert(entry_path.clone());

        let err = backend.delete("locked-delete").await.unwrap_err();
        match err {
            VaultError::Filesystem {
                path, permission, ..
            } => {
                assert_eq!(path, entry_path.display().to_string());
                assert_eq!(permission, "write");
            }
            other => panic!("expected VaultError::Filesystem, got {other:?}"),
        }
    }

    /// AC3: corrupted ciphertext / a failed AES-GCM auth tag must surface as
    /// a typed `VaultError::Decryption` carrying the entry path, not a
    /// generic `VaultError::Other`.
    #[tokio::test]
    async fn retrieve_corrupt_ciphertext_returns_decryption_error() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("corrupt-me", "value").await.unwrap();
        let entry_path = backend.entry_path("corrupt-me").await.unwrap();

        // Flip a byte in the stored `iv:authTag:ciphertext` encoding so the
        // AES-GCM auth tag fails to verify on retrieve.
        {
            let mut files = host.files.lock().unwrap();
            let data = files.get_mut(&entry_path).expect("entry must exist");
            let last = data.len() - 1;
            data[last] = if data[last] == b'A' { b'B' } else { b'A' };
        }

        let err = backend.retrieve("corrupt-me").await.unwrap_err();
        match err {
            VaultError::Decryption { path, .. } => {
                assert_eq!(path, entry_path.display().to_string());
            }
            other => panic!("expected VaultError::Decryption, got {other:?}"),
        }
    }

    /// Regression test for PR #135 review feedback: an on-disk entry that
    /// isn't even valid UTF-8 (the stored `iv:authTag:ciphertext` encoding is
    /// always UTF-8 text) is the same class of corruption as a bad auth tag
    /// and must surface as `VaultError::Decryption`, not a generic `Other`.
    #[tokio::test]
    async fn retrieve_non_utf8_entry_returns_decryption_error() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("garbled", "value").await.unwrap();
        let entry_path = backend.entry_path("garbled").await.unwrap();

        // Overwrite with raw bytes that are not valid UTF-8 at all (0xFF is
        // never a valid UTF-8 lead or continuation byte).
        host.files
            .lock()
            .unwrap()
            .insert(entry_path.clone(), vec![0xFF, 0xFE, 0xFD]);

        let err = backend.retrieve("garbled").await.unwrap_err();
        match err {
            VaultError::Decryption { path, .. } => {
                assert_eq!(path, entry_path.display().to_string());
            }
            other => panic!("expected VaultError::Decryption, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn file_backend_delete_removes_secret() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        backend.store("delete-me", "temp").await.unwrap();
        assert!(backend.exists("delete-me").await.unwrap());
        backend.delete("delete-me").await.unwrap();
        assert!(!backend.exists("delete-me").await.unwrap());
    }

    #[tokio::test]
    async fn file_backend_delete_missing_returns_not_found() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        let result = backend.delete("nonexistent").await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
    }

    #[tokio::test]
    async fn file_backend_list_returns_stored_names() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        backend.store("alpha", "val-a").await.unwrap();
        backend.store("beta", "val-b").await.unwrap();
        let mut names = backend.list().await.unwrap();
        names.sort();
        assert_eq!(names, vec!["alpha", "beta"]);
    }

    /// Configured storage can contain unrelated filenames. A secret suffix
    /// alone does not make a non-ASCII filename an encoded credential ID.
    #[tokio::test]
    async fn file_backend_list_ignores_non_ascii_filenames() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend.store("alpha", "value").await.unwrap();
        host.write_file(&storage.join("aéb.sec"), b"unrelated", 0o600)
            .await
            .unwrap();

        assert_eq!(backend.list().await.unwrap(), ["alpha"]);
    }

    /// A dangling `.sec` link names no secret, so listing omits it (as the
    /// TypeScript backend does) instead of reporting an ID that cannot be read.
    #[tokio::test]
    async fn file_backend_list_omits_dangling_secret_only_entry() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend.store("alpha", "value").await.unwrap();
        let dangling = storage.join(format!("{}.sec", hex_encode(b"ghost")));
        host.write_file(&dangling, b"", 0o600).await.unwrap();
        host.dangling.lock().unwrap().insert(dangling);

        assert_eq!(backend.list().await.unwrap(), ["alpha"]);
    }

    /// A secret-only entry that exists but cannot be read is still a secret:
    /// listing reports it (as the TypeScript backend does) instead of
    /// silently omitting it.
    #[tokio::test]
    async fn file_backend_list_reports_unreadable_secret_only_entry() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend.store("alpha", "value").await.unwrap();
        let locked = storage.join(format!("{}.sec", hex_encode(b"locked")));
        host.write_file(&locked, b"opaque", 0o600).await.unwrap();
        host.deny_read.lock().unwrap().insert(locked);

        let mut names = backend.list().await.unwrap();
        names.sort();
        assert_eq!(names, ["alpha", "locked"]);
    }

    // -----------------------------------------------------------------
    // SigningBackend (issue #289)
    // -----------------------------------------------------------------

    /// A configured secret directory must not put an enrolled signing key
    /// at risk when both resources use the same identifier.
    #[tokio::test]
    async fn configured_signing_directory_preserves_enrolled_key() {
        let host = make_test_host();
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(host.config_dir.join("signing").display().to_string());
        let backend = FileBackend::from_config(host, &config).unwrap();
        backend
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let before = backend.get_public_key("shared").await.unwrap();
        assert!(!backend.exists("shared").await.unwrap());
        assert!(backend.list().await.unwrap().is_empty());
        backend.store("shared", "secret").await.unwrap();
        assert_eq!(backend.retrieve("shared").await.unwrap(), "secret");
        assert_eq!(backend.list().await.unwrap(), ["shared"]);
        backend.delete("shared").await.unwrap();
        let after = backend.get_public_key("shared").await.unwrap();
        assert_eq!(before.public_key_pem, after.public_key_pem);
        backend.sign_with_key("shared", b"message").await.unwrap();
    }

    /// The master key of a configured store lives in that directory, and
    /// secret-only `.sec` entries are sealed under it just as `.enc` entries
    /// are. Losing that key must not let a later write mint a fresh one that
    /// orphans them, whichever suffix the existing records use.
    #[tokio::test]
    async fn configured_store_refuses_to_recreate_a_key_under_existing_records() {
        for directory in ["/custom/file", "/test/config/signing"] {
            let host = make_test_host();
            let mut config = crate::config::default_config();
            config.backends[0].path = Some(directory.to_string());
            let backend = FileBackend::from_config(host.clone(), &config).unwrap();
            backend.store("record", "secret").await.unwrap();
            let suffix = if directory.ends_with("signing") {
                SECRET_ONLY_SUFFIX
            } else {
                SECRET_SUFFIX
            };
            let record = Path::new(directory).join(format!("{}{suffix}", hex_encode(b"record")));
            assert!(host.file_exists(&record).await.unwrap(), "{record:?}");
            let key_path = Path::new(directory).join(KEY_FILE);
            // The key sits beside the configured entries, not in the default directory.
            assert!(host.file_exists(&key_path).await.unwrap());
            assert!(
                !host
                    .file_exists(Path::new("/test/config/file/.key"))
                    .await
                    .unwrap()
            );
            host.delete_file(&key_path).await.unwrap();

            let err = backend.store("another", "value").await.unwrap_err();
            assert!(
                matches!(&err, VaultError::Decryption { message, .. }
                    if message.contains("Refusing to create a new key")
                        && message.contains(&record.display().to_string())),
                "{err:?}"
            );
            assert!(!host.file_exists(&key_path).await.unwrap());
        }
    }

    /// While the key is missing, an established `.enc` entry that does not
    /// authenticate as a signing identity counts as a sealed record wherever
    /// it lives. Failing to authenticate under the (missing) store key proves
    /// nothing, so even in the live signing directory it may be a secret
    /// sealed under the lost key, and creation is refused.
    #[tokio::test]
    async fn unauthenticated_established_entry_blocks_key_creation_in_every_layout() {
        let mut unknown_key = [0u8; GCM_KEY_BYTES];
        getrandom::fill(&mut unknown_key).unwrap();
        let envelope = encrypt_gcm(&unknown_key, "unknown-owner").unwrap();
        for (directory, refused) in [("/custom/file", true), ("/test/config/signing", true)] {
            let host = make_test_host();
            let mut config = crate::config::default_config();
            config.backends[0].path = Some(directory.to_string());
            let backend = FileBackend::from_config(host.clone(), &config).unwrap();
            let unknown = Path::new(directory).join(format!("{}.enc", hex_encode(b"unknown")));
            host.files
                .lock()
                .unwrap()
                .insert(unknown.clone(), envelope.clone().into_bytes());

            let result = backend.store("fresh", "value").await;
            if refused {
                assert!(
                    matches!(&result, Err(VaultError::Decryption { message, .. })
                        if message.contains("Refusing to create a new key")),
                    "{result:?}"
                );
                assert!(
                    !host
                        .file_exists(&Path::new(directory).join(KEY_FILE))
                        .await
                        .unwrap()
                );
            } else {
                result.unwrap();
                assert_eq!(backend.retrieve("fresh").await.unwrap(), "value");
            }
            assert_eq!(host.read_file(&unknown).await.unwrap(), envelope.as_bytes());
        }
    }

    /// A stale `.keys.wrap.r` (repair pending) makes the ownership
    /// classifier reserve any `.enc` that does not authenticate under the
    /// store key. That must not let a missing or malformed key be recreated
    /// or replaced under the store's real secrets, in the default directory
    /// or a configured one.
    #[tokio::test]
    async fn stale_repair_candidate_does_not_hide_secrets_from_key_repair() {
        for configured in [None, Some("/custom/file")] {
            for malformed in [false, true] {
                let host = make_test_host();
                let backend = match configured {
                    None => FileBackend::new(host.clone()),
                    Some(directory) => {
                        let mut config = crate::config::default_config();
                        config.backends[0].path = Some(directory.to_string());
                        FileBackend::from_config(host.clone(), &config).unwrap()
                    }
                };
                backend.store("record", "secret").await.unwrap();
                let directory = backend.storage_layout().await.unwrap().directory;
                let record = directory.join(format!("{}{SECRET_SUFFIX}", hex_encode(b"record")));
                assert!(host.file_exists(&record).await.unwrap(), "{record:?}");
                let key_path = directory.join(KEY_FILE);
                let original = host.read_file(&key_path).await.unwrap();
                let mut stale = [0u8; GCM_KEY_BYTES];
                getrandom::fill(&mut stale).unwrap();
                host.write_file(&host.config_dir.join(".keys.wrap.r"), &stale, 0o600)
                    .await
                    .unwrap();
                // A key with a trailing newline is malformed but recoverable.
                let damaged = [original.as_slice(), b"\n"].concat();
                if malformed {
                    host.write_file(&key_path, &damaged, 0o600).await.unwrap();
                } else {
                    host.delete_file(&key_path).await.unwrap();
                }

                let err = backend.store("another", "value").await.unwrap_err();
                let refusal = if malformed {
                    "Refusing to replace it"
                } else {
                    "Refusing to create a new key"
                };
                assert!(
                    matches!(&err, VaultError::Decryption { message, .. }
                        if message.contains(refusal)
                            && message.contains(&record.display().to_string())),
                    "{configured:?} malformed={malformed}: {err:?}"
                );
                if malformed {
                    assert_eq!(host.read_file(&key_path).await.unwrap(), damaged);
                } else {
                    assert!(!host.file_exists(&key_path).await.unwrap());
                }
            }
        }
    }

    /// A legacy `.enc` secret in the shared signing directory (written before
    /// the secret-only `.sec` name existed) still depends on the store key.
    #[tokio::test]
    async fn legacy_secret_in_shared_signing_directory_blocks_key_creation() {
        let host = make_test_host();
        let directory = host.config_dir.join("signing");
        let mut key = [0u8; GCM_KEY_BYTES];
        getrandom::fill(&mut key).unwrap();
        let legacy = directory.join(format!("{}{SECRET_SUFFIX}", hex_encode(b"legacy")));
        host.write_file(
            &legacy,
            encrypt_gcm(&key, "secret").unwrap().as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(directory.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();

        let err = backend.store("fresh", "value").await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, .. }
                if message.contains("Refusing to create a new key")
                    && message.contains(&legacy.display().to_string())),
            "{err:?}"
        );
        assert!(!host.file_exists(&directory.join(KEY_FILE)).await.unwrap());
    }

    /// A proven signing identity in the shared directory is sealed under
    /// `.keys.wrap`, not the store key, so it does not block key creation.
    #[tokio::test]
    async fn proven_signing_identity_does_not_block_key_creation() {
        let host = make_test_host();
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(host.config_dir.join("signing").display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend
            .generate_signing_key("identity", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        backend.store("fresh", "value").await.unwrap();
        assert_eq!(backend.retrieve("fresh").await.unwrap(), "value");
        backend.sign_with_key("identity", b"message").await.unwrap();
    }

    /// While `.keys.wrap` is missing or malformed, only a `.enc` entry in the
    /// signing directory that authenticates under the directory's own,
    /// unaliased `.key` is excluded as a file-store secret. A `.sig` is never
    /// a file-store secret, and a linked `.key` proves nothing.
    #[tokio::test]
    async fn file_store_secret_exclusion_requires_enc_and_an_unaliased_key() {
        use crate::util::persistent_key::{FileStoreSecrets, ForeignRecords};
        let mut key = [0u8; GCM_KEY_BYTES];
        getrandom::fill(&mut key).unwrap();
        let envelope = encrypt_gcm(&key, "secret").unwrap();
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let enc = signing.join(format!("{}{SECRET_SUFFIX}", hex_encode(b"record")));
        let sig = signing.join(format!("{}.sig", hex_encode(b"record")));
        for path in [&enc, &sig] {
            host.write_file(path, envelope.as_bytes(), 0o600)
                .await
                .unwrap();
        }
        host.write_file(&signing.join(KEY_FILE), &key, 0o600)
            .await
            .unwrap();

        assert!(FileStoreSecrets.owns(host.as_ref(), &enc).await);
        assert!(!FileStoreSecrets.owns(host.as_ref(), &sig).await);

        host.aliases
            .lock()
            .unwrap()
            .insert(signing.join(KEY_FILE), PathBuf::from("/elsewhere/.key"));
        assert!(!FileStoreSecrets.owns(host.as_ref(), &enc).await);
    }

    /// Under wasm32 on Windows the core spells the signing directory
    /// `C:\cfg/signing`. A configured spelling of that same directory, with
    /// backslashes, other letter case, or through a junction, must still be
    /// recognized as the signing directory.
    #[tokio::test]
    async fn windows_spellings_of_the_signing_directory_are_shared() {
        for configured in [
            r"C:\cfg\signing",
            r"c:\CFG\Signing",
            r"C:\link",
            r"c:\cfg\SIGNING",
        ] {
            let host = make_host_on(Platform::Windows, r"C:\cfg");
            host.aliases.lock().unwrap().extend([
                (PathBuf::from(r"C:\link"), PathBuf::from(r"C:\cfg\signing")),
                (
                    PathBuf::from(r"c:\CFG\Signing"),
                    PathBuf::from(r"C:\cfg\signing"),
                ),
            ]);
            let mut config = crate::config::default_config();
            config.backends[0].path = Some(configured.to_string());
            let backend = FileBackend::from_config(host, &config).unwrap();
            let layout = backend.storage_layout().await.unwrap();
            assert!(
                layout.signing == SigningOverlap::Shared,
                "{configured} must share the signing directory"
            );
        }

        let host = make_host_on(Platform::Windows, r"C:\cfg");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(r"C:\cfg\secrets".to_string());
        let backend = FileBackend::from_config(host, &config).unwrap();
        let layout = backend.storage_layout().await.unwrap();
        assert!(layout.signing == SigningOverlap::Separate);
    }

    /// Normalized Windows canonical paths must still accept a legitimate
    /// entry, including one whose requested spelling differs in case from
    /// its resolved parent, and still reject an aliased one.
    #[tokio::test]
    async fn windows_alias_check_accepts_entries_and_rejects_links() {
        let host = make_host_on(Platform::Windows, r"C:\cfg");
        host.aliases.lock().unwrap().extend([
            (
                PathBuf::from(r"c:\CFG\secrets"),
                PathBuf::from(r"C:\cfg\secrets"),
            ),
            (
                PathBuf::from(r"c:\CFG\secrets/linked.enc"),
                PathBuf::from(r"C:\cfg\.keys.wrap"),
            ),
        ]);
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(r"c:\CFG\secrets".to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend
            .ensure_unaliased(Path::new(r"c:\CFG\secrets/missing.enc"))
            .await
            .unwrap();
        backend
            .ensure_unaliased(Path::new(r"C:\cfg\secrets/missing.enc"))
            .await
            .unwrap();
        assert!(
            backend
                .ensure_unaliased(Path::new(r"c:\CFG\secrets/linked.enc"))
                .await
                .is_err()
        );

        backend.store("alpha", "secret").await.unwrap();
        assert_eq!(backend.retrieve("alpha").await.unwrap(), "secret");
        assert_eq!(backend.list().await.unwrap(), ["alpha"]);
    }

    /// A secret created before its directory becomes the signing target keeps
    /// the established `.enc` name. Later signing enrollment with the same id
    /// must select the signing-only namespace instead of treating that secret
    /// as a pre-existing identity.
    #[tokio::test]
    async fn secret_first_then_signing_enrollment_with_the_same_id_does_not_collide() {
        let host = make_test_host();
        let isolated = host.config_dir.join("isolated");
        let signing = host.config_dir.join("signing");
        let mut isolated_config = crate::config::default_config();
        isolated_config.backends[0].path = Some(isolated.display().to_string());
        let isolated_backend = FileBackend::from_config(host.clone(), &isolated_config).unwrap();
        isolated_backend
            .store("shared", "secret-value")
            .await
            .unwrap();

        // Model the configured directory later becoming `<config_dir>/signing`:
        // the filesystem preserves the already-published secret filename and
        // key while alias resolution changes where the directory is reached.
        {
            let mut files = host.files.lock().unwrap();
            for name in [KEY_FILE, "736861726564.enc"] {
                let bytes = files
                    .remove(&isolated.join(name))
                    .expect("the isolated secret store must contain its key and entry");
                files.insert(signing.join(name), bytes);
            }
        }

        let mut shared_config = crate::config::default_config();
        shared_config.backends[0].path = Some(signing.display().to_string());
        let shared_backend = FileBackend::from_config(host.clone(), &shared_config).unwrap();
        shared_backend
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        {
            let files = host.files.lock().unwrap();
            assert!(
                files.contains_key(&signing.join("736861726564.enc")),
                "the established filename must remain the secret entry"
            );
            assert!(
                files.contains_key(&signing.join("736861726564.sig")),
                "the signing identity must use its collision-safe filename"
            );
        }

        assert_eq!(
            shared_backend.retrieve("shared").await.unwrap(),
            "secret-value"
        );
        let signature = shared_backend
            .sign_with_key("shared", b"payload")
            .await
            .unwrap();
        let public_key = shared_backend.get_public_key("shared").await.unwrap();
        let verifying_key =
            crate::signing::ml_dsa::parse_public_key_pem(&public_key.public_key_pem).unwrap();
        assert!(crate::signing::ml_dsa::verify(
            &verifying_key,
            b"payload",
            &signature
        ));
    }

    /// A secret that owns the established `.enc` filename is not a signing
    /// identity. Read-only signing lookup must report the typed absence and
    /// must not create signing wrapping state merely because the two stores
    /// currently share a directory.
    #[tokio::test]
    async fn secret_first_signing_lookup_reports_not_found_without_initializing_wrap_state() {
        let host = make_test_host();
        let isolated = host.config_dir.join("isolated");
        let signing = host.config_dir.join("signing");
        let mut isolated_config = crate::config::default_config();
        isolated_config.backends[0].path = Some(isolated.display().to_string());
        let isolated_backend = FileBackend::from_config(host.clone(), &isolated_config).unwrap();
        isolated_backend
            .store("shared", "secret-value")
            .await
            .unwrap();

        {
            let mut files = host.files.lock().unwrap();
            for name in [KEY_FILE, "736861726564.enc"] {
                let bytes = files
                    .remove(&isolated.join(name))
                    .expect("the isolated store must contain its key and secret entry");
                files.insert(signing.join(name), bytes);
            }
        }

        let mut shared_config = crate::config::default_config();
        shared_config.backends[0].path = Some(signing.display().to_string());
        let shared_backend = FileBackend::from_config(host.clone(), &shared_config).unwrap();
        let error = shared_backend.get_public_key("shared").await.unwrap_err();

        assert!(matches!(error, VaultError::SigningKeyNotFound { .. }));
        assert!(
            !host
                .file_exists(&host.config_dir.join(".keys.wrap"))
                .await
                .unwrap(),
            "lookup must not create wrapping state for a secret-owned filename"
        );
        assert_eq!(
            shared_backend.retrieve("shared").await.unwrap(),
            "secret-value"
        );
    }

    /// Legacy `.enc` credentials and signing keys must remain distinguishable
    /// in a shared directory even though their envelope format is identical.
    #[tokio::test]
    async fn shared_store_lists_and_removes_only_authenticated_secrets() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend
            .generate_signing_key("identity", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let key = Zeroizing::new([42; GCM_KEY_BYTES]);
        host.write_file(&signing.join(KEY_FILE), key.as_ref(), 0o600)
            .await
            .unwrap();
        let legacy = signing.join("6c6567616379.enc");
        host.write_file(
            &legacy,
            encrypt_gcm(key.as_ref(), "value").unwrap().as_bytes(),
            0o600,
        )
        .await
        .unwrap();

        assert!(backend.exists("legacy").await.unwrap());
        assert_eq!(backend.list().await.unwrap(), ["legacy"]);
        assert_eq!(backend.retrieve("legacy").await.unwrap(), "value");
        backend.store("legacy", "updated").await.unwrap();
        assert_eq!(backend.retrieve("legacy").await.unwrap(), "updated");
        assert!(
            !host
                .file_exists(&legacy.with_extension("sec"))
                .await
                .unwrap()
        );
        backend.delete("legacy").await.unwrap();
        assert!(!host.file_exists(&legacy).await.unwrap());
        assert!(!backend.exists("identity").await.unwrap());
        assert!(backend.list().await.unwrap().is_empty());
        backend.sign_with_key("identity", b"message").await.unwrap();
    }

    /// Detached signing envelopes retain their ownership if the signing alias
    /// later returns, even when a secret uses the same ID in the meantime.
    #[tokio::test]
    async fn detached_signing_envelope_stays_outside_secret_namespace() {
        let host = make_test_host();
        let original = FileBackend::new(host.clone());
        original
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let public = original.get_public_key("shared").await.unwrap();
        let signing_entry = host.config_dir.join("signing/736861726564.enc");
        let storage = host.config_dir.join("isolated");
        let detached_entry = storage.join("736861726564.enc");
        // Model a former signing alias by keeping its sealed bytes in the
        // selected store after they cease to resolve under `signing/`.
        let envelope = host.read_file(&signing_entry).await.unwrap();
        host.delete_file(&signing_entry).await.unwrap();
        host.write_file(&detached_entry, &envelope, 0o600)
            .await
            .unwrap();
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();

        assert!(!backend.exists("shared").await.unwrap());
        assert!(backend.list().await.unwrap().is_empty());
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::SecretNotFound { .. }
        ));
        backend.store("shared", "secret").await.unwrap();
        assert_eq!(backend.retrieve("shared").await.unwrap(), "secret");
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);

        host.write_file(&signing_entry, &envelope, 0o600)
            .await
            .unwrap();
        assert_eq!(
            original.get_public_key("shared").await.unwrap().kid,
            public.kid
        );
    }

    /// v1 variant of `detached_signing_envelope_stays_outside_secret_namespace`:
    /// a classical (Ed25519) identity sealed under the pre-ML-DSA HKDF-SHA256
    /// derivation is still a signing identity, so a configured store that is
    /// not the signing directory must not list, overwrite, or delete it.
    #[tokio::test]
    async fn detached_v1_signing_envelope_stays_outside_secret_namespace() {
        const ED25519_PKCS8_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
             MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n\
             -----END PRIVATE KEY-----\n";
        let host = make_test_host();
        let original = FileBackend::new(host.clone());
        // Enrolling any identity publishes the active wrapping key.
        original
            .generate_signing_key("other", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let wrap_key = Zeroizing::new(
            host.read_file(&host.config_dir.join(".keys.wrap"))
                .await
                .unwrap(),
        );
        let mut v1_key = Zeroizing::new([0u8; GCM_KEY_BYTES]);
        hkdf::Hkdf::<sha2::Sha256>::new(None, &wrap_key)
            .expand(
                b"vaultkeeper-core/backend/file/signing-key/v1",
                v1_key.as_mut(),
            )
            .unwrap();
        let envelope = encrypt_gcm(v1_key.as_ref(), ED25519_PKCS8_PEM)
            .unwrap()
            .into_bytes();
        let storage = host.config_dir.join("isolated");
        let detached_entry = storage.join("736861726564.enc");
        host.write_file(&detached_entry, &envelope, 0o600)
            .await
            .unwrap();
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();

        assert!(!backend.exists("shared").await.unwrap());
        assert!(backend.list().await.unwrap().is_empty());
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::SecretNotFound { .. }
        ));
        backend.store("shared", "secret").await.unwrap();
        assert_eq!(backend.retrieve("shared").await.unwrap(), "secret");
        assert_eq!(backend.list().await.unwrap(), ["shared"]);
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);

        // Restored under `signing/`, it is still recognised as a signing
        // identity and refused with replacement guidance.
        host.write_file(
            &host.config_dir.join("signing/736861726564.enc"),
            &envelope,
            0o600,
        )
        .await
        .unwrap();
        assert!(matches!(
            original.get_public_key("shared").await.unwrap_err(),
            VaultError::InvalidKeyMaterial { .. }
        ));
    }

    /// Outside the signing directory, classifying established entries needs
    /// only the signing-domain proof, never the secret key or plaintext, and
    /// one unreadable entry must not fail the whole listing.
    #[tokio::test]
    async fn non_signing_store_classifies_without_secret_key_and_skips_unreadable_entries() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        // Active wrapping state requires per-entry authentication.
        backend
            .generate_signing_key("identity", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        backend.store("alpha", "a").await.unwrap();
        backend.store("beta", "b").await.unwrap();
        host.deny_read
            .lock()
            .unwrap()
            .insert(storage.join(KEY_FILE));
        host.deny_read
            .lock()
            .unwrap()
            .insert(storage.join("62657461.enc"));

        assert!(backend.exists("alpha").await.unwrap());
        assert_eq!(backend.list().await.unwrap(), ["alpha"]);
    }

    /// The implicit default directory can also be a former signing target.
    /// Removing that alias must not reclassify an authenticated private-key
    /// envelope as an ordinary secret that store or delete may destroy.
    #[tokio::test]
    async fn implicit_default_preserves_a_detached_signing_envelope() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        // An unrelated secret proves that `.key` may coexist with signing
        // ciphertext and therefore cannot establish per-entry ownership.
        backend.store("ordinary", "value").await.unwrap();
        backend
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let signing_entry = host.config_dir.join("signing/736861726564.enc");
        let detached_entry = host.config_dir.join("file/736861726564.enc");
        // Model `<config_dir>/signing` having resolved to the implicit
        // `<config_dir>/file` store before the alias was removed.
        let envelope = host.read_file(&signing_entry).await.unwrap();
        host.delete_file(&signing_entry).await.unwrap();
        host.write_file(&detached_entry, &envelope, 0o600)
            .await
            .unwrap();

        assert!(!backend.exists("shared").await.unwrap());
        assert_eq!(backend.list().await.unwrap(), ["ordinary"]);
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::SecretNotFound { .. }
        ));
        backend.store("shared", "secret").await.unwrap();
        assert_eq!(backend.retrieve("shared").await.unwrap(), "secret");
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);
        assert_eq!(backend.retrieve("ordinary").await.unwrap(), "value");
    }

    /// An unreadable legacy entry is indeterminate once signing wrapping
    /// state exists. Destructive operations must preserve it rather than use
    /// a failed ownership read as permission to overwrite or delete it.
    #[tokio::test]
    async fn implicit_default_preserves_an_unreadable_ambiguous_envelope() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("ordinary", "value").await.unwrap();
        backend
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let signing_entry = host.config_dir.join("signing/736861726564.enc");
        let detached_entry = host.config_dir.join("file/736861726564.enc");
        let envelope = host.read_file(&signing_entry).await.unwrap();
        host.write_file(&detached_entry, &envelope, 0o600)
            .await
            .unwrap();
        host.deny_read
            .lock()
            .unwrap()
            .insert(detached_entry.clone());

        assert!(matches!(
            backend.store("shared", "replacement").await.unwrap_err(),
            VaultError::Filesystem { .. }
        ));
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::Filesystem { .. }
        ));
        host.deny_read.lock().unwrap().remove(&detached_entry);
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);
    }

    /// A repair candidate without the active wrapping-key name is evidence of
    /// interrupted or externally damaged signing state, not permission to
    /// classify a detached envelope as an ordinary secret. Ordinary entries
    /// that authenticate with the storage key remain mutable, and deletion
    /// must not leave an older value that reappears after repair completes.
    #[tokio::test]
    async fn implicit_default_preserves_an_envelope_with_candidate_only_wrap_state() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("ordinary", "value").await.unwrap();
        backend
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let wrap_path = host.config_dir.join(".keys.wrap");
        let candidate_path = host.config_dir.join(".keys.wrap.r");
        let wrap_key = host.read_file(&wrap_path).await.unwrap();
        host.delete_file(&wrap_path).await.unwrap();
        host.write_file(&candidate_path, &wrap_key, 0o600)
            .await
            .unwrap();

        assert_eq!(backend.retrieve("ordinary").await.unwrap(), "value");
        backend.store("ordinary", "updated").await.unwrap();
        assert_eq!(backend.retrieve("ordinary").await.unwrap(), "updated");
        backend.delete("ordinary").await.unwrap();
        assert!(!backend.exists("ordinary").await.unwrap());

        let signing_entry = host.config_dir.join("signing/736861726564.enc");
        let detached_entry = host.config_dir.join("file/736861726564.enc");
        let envelope = host.read_file(&signing_entry).await.unwrap();
        host.write_file(&detached_entry, &envelope, 0o600)
            .await
            .unwrap();

        assert!(!backend.exists("shared").await.unwrap());
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::SecretNotFound { .. }
        ));
        backend.store("shared", "secret").await.unwrap();
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);

        host.write_file(&wrap_path, &wrap_key, 0o600).await.unwrap();
        host.delete_file(&candidate_path).await.unwrap();
        assert!(!backend.exists("ordinary").await.unwrap());
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);
    }

    /// A replacement in the unambiguous namespace must remain current until
    /// an older ambiguous `.enc` copy can be classified and removed. Reporting
    /// successful deletion while repair state reserves that older copy would
    /// let it reappear as the same ID when repair completes.
    #[tokio::test]
    async fn configured_store_delete_preserves_replacement_while_older_copy_is_reserved() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend.store("shared", "original").await.unwrap();

        let established = storage.join("736861726564.enc");
        let wrong_key = Zeroizing::new([42; GCM_KEY_BYTES]);
        host.write_file(
            &established,
            encrypt_gcm(wrong_key.as_ref(), "stale").unwrap().as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        let candidate = host.config_dir.join(".keys.wrap.r");
        host.write_file(&candidate, &[7; GCM_KEY_BYTES], 0o600)
            .await
            .unwrap();

        backend.store("shared", "replacement").await.unwrap();
        let isolated = storage.join("736861726564.sec");
        assert!(host.file_exists(&isolated).await.unwrap());

        assert!(backend.delete("shared").await.is_err());
        assert_eq!(backend.retrieve("shared").await.unwrap(), "replacement");
        assert!(host.file_exists(&isolated).await.unwrap());

        host.delete_file(&candidate).await.unwrap();
        backend.delete("shared").await.unwrap();
        assert!(!backend.exists("shared").await.unwrap());
        assert!(!host.file_exists(&established).await.unwrap());
        assert!(!host.file_exists(&isolated).await.unwrap());
    }

    /// Listing is best-effort per entry. When the signing wrapping key cannot
    /// be read, a configured store cannot decide who owns an unauthenticated
    /// established entry: listing omits it instead of failing, while store
    /// and delete still fail closed.
    #[tokio::test]
    async fn configured_list_reserves_entries_when_wrap_key_is_unreadable() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = crate::config::default_config();
        config.backends[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_config(host.clone(), &config).unwrap();
        backend.store("kept", "value").await.unwrap();
        // A secret-only entry needs no ownership decision and stays listed.
        host.rename_file(&storage.join("6b657074.enc"), &storage.join("6b657074.sec"))
            .await
            .unwrap();

        let foreign = storage.join("666f726569676e.enc");
        let wrong_key = Zeroizing::new([42; GCM_KEY_BYTES]);
        host.write_file(
            &foreign,
            encrypt_gcm(wrong_key.as_ref(), "unknown")
                .unwrap()
                .as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        let wrap = host.config_dir.join(".keys.wrap");
        host.write_file(&wrap, &[9; GCM_KEY_BYTES], 0o600)
            .await
            .unwrap();
        host.deny_read.lock().unwrap().insert(wrap);

        assert_eq!(backend.list().await.unwrap(), ["kept"]);
        assert!(backend.store("foreign", "value").await.is_err());
        assert!(backend.delete("foreign").await.is_err());
        assert!(host.file_exists(&foreign).await.unwrap());
    }

    /// A legacy host without alias resolution still exposes wrapping-key
    /// evidence. Its implicit default must preserve authenticated signing
    /// envelopes even though it cannot determine the live directory overlap.
    #[tokio::test]
    async fn implicit_default_without_alias_resolution_preserves_signing_envelopes() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("ordinary", "value").await.unwrap();
        backend
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let signing_entry = host.config_dir.join("signing/736861726564.enc");
        let detached_entry = host.config_dir.join("file/736861726564.enc");
        let envelope = host.read_file(&signing_entry).await.unwrap();
        host.write_file(&detached_entry, &envelope, 0o600)
            .await
            .unwrap();
        *host.supports_canonicalize.lock().unwrap() = false;

        assert!(!backend.exists("shared").await.unwrap());
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::SecretNotFound { .. }
        ));
        backend.store("shared", "secret").await.unwrap();
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);
    }

    /// A signing lookup outage does not turn a damaged credential into a
    /// missing one or block normal recovery through store and delete.
    #[tokio::test]
    async fn corrupt_legacy_secret_stays_repairable_when_signing_is_unresolvable() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("legacy", "initial").await.unwrap();
        let entry = host.config_dir.join("file/6c6567616379.enc");
        let wrong_key = Zeroizing::new([42; GCM_KEY_BYTES]);
        host.write_file(
            &entry,
            encrypt_gcm(wrong_key.as_ref(), "corruption")
                .unwrap()
                .as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        host.deny_canonicalize
            .lock()
            .unwrap()
            .insert(host.config_dir.join("signing"));

        assert!(matches!(
            backend.retrieve("legacy").await.unwrap_err(),
            VaultError::Decryption { .. }
        ));
        assert!(backend.exists("legacy").await.unwrap());
        assert_eq!(backend.list().await.unwrap(), ["legacy"]);
        backend.store("legacy", "replacement").await.unwrap();
        assert_eq!(backend.retrieve("legacy").await.unwrap(), "replacement");
        backend.delete("legacy").await.unwrap();
        host.deny_canonicalize.lock().unwrap().clear();
        assert!(!backend.exists("legacy").await.unwrap());
    }

    /// A structurally invalid envelope cannot be a signing identity and
    /// therefore needs no wrapping-key lookup to diagnose or remove it.
    #[tokio::test]
    async fn malformed_legacy_secret_does_not_depend_on_the_wrapping_key() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("legacy", "initial").await.unwrap();
        let entry = host.config_dir.join("file/6c6567616379.enc");
        host.write_file(&entry, b"x:y:z", 0o600).await.unwrap();
        let wrap_key = host.config_dir.join(".keys.wrap");
        host.write_file(&wrap_key, &[42; GCM_KEY_BYTES], 0o600)
            .await
            .unwrap();
        host.deny_read.lock().unwrap().insert(wrap_key);

        assert!(matches!(
            backend.retrieve("legacy").await.unwrap_err(),
            VaultError::Decryption { .. }
        ));
        backend.delete("legacy").await.unwrap();
        assert!(!backend.exists("legacy").await.unwrap());
    }

    /// An unreadable signing wrapping key must not block a healthy secret that
    /// authenticates under the store's own key, in either default or
    /// configured stores. Ownership the secret key cannot prove still fails.
    #[tokio::test]
    async fn unreadable_wrapping_key_does_not_block_authenticated_secrets() {
        for configured in [false, true] {
            let host = make_test_host();
            let storage = host
                .config_dir
                .join(if configured { "isolated" } else { "file" });
            let mut config = crate::config::default_config();
            if configured {
                config.backends[0].path = Some(storage.display().to_string());
            }
            let backend = FileBackend::from_config(host.clone(), &config).unwrap();
            backend.store("healthy", "value").await.unwrap();
            backend.store("damaged", "value").await.unwrap();
            let damaged = storage.join(format!("{}.enc", hex_encode(b"damaged")));
            let other_key = [7u8; GCM_KEY_BYTES];
            let foreign = encrypt_gcm(&other_key, "x").unwrap();
            host.write_file(&damaged, foreign.as_bytes(), 0o600)
                .await
                .unwrap();
            let wrap_key = host.config_dir.join(".keys.wrap");
            host.write_file(&wrap_key, &[42; GCM_KEY_BYTES], 0o600)
                .await
                .unwrap();
            host.deny_read.lock().unwrap().insert(wrap_key);

            assert_eq!(backend.retrieve("healthy").await.unwrap(), "value");
            assert!(backend.exists("healthy").await.unwrap());
            assert_eq!(backend.list().await.unwrap(), ["healthy"]);
            backend.store("healthy", "updated").await.unwrap();
            assert_eq!(backend.retrieve("healthy").await.unwrap(), "updated");
            backend.delete("healthy").await.unwrap();
            assert!(!backend.exists("healthy").await.unwrap());
            // An entry the secret key cannot authenticate stays undecided.
            assert!(matches!(
                backend.retrieve("damaged").await.unwrap_err(),
                VaultError::Filesystem { .. }
            ));
        }
    }

    /// AC1/AC2: `sign_with_key` on `FileBackend` produces a signature
    /// verifiable against the enrolled key's public half, and the private
    /// key never surfaces through `SecretBackend::retrieve` for the same id
    /// — the signing namespace is entirely separate from the secret store.
    #[tokio::test]
    async fn file_backend_sign_with_key_verifies_and_never_leaks_through_retrieve() {
        let host = make_test_host();
        let backend = FileBackend::new(host);

        backend
            .generate_signing_key("release-key", crate::types::SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let public_key = backend.get_public_key("release-key").await.unwrap();
        let message = b"vaultkeeper release artifact";
        let signature = backend.sign_with_key("release-key", message).await.unwrap();

        let verifying_key =
            crate::signing::ml_dsa::parse_public_key_pem(&public_key.public_key_pem).unwrap();
        assert!(crate::signing::ml_dsa::verify(
            &verifying_key,
            message,
            &signature
        ));

        // No secret was ever `store()`d under this id — the private key
        // must not be reachable through the ordinary secret-retrieval path.
        let err = backend.retrieve("release-key").await.unwrap_err();
        assert!(matches!(err, VaultError::SecretNotFound { .. }));
    }

    /// AC1 negative case: a wrong/absent signing-key id is a typed error, not
    /// a panic. (The backend is keyed by id; JWS-header `kid` is a separate,
    /// public-key-derived concept.)
    #[tokio::test]
    async fn file_backend_sign_with_key_unknown_id_is_typed_error() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        let err = backend
            .sign_with_key("does-not-exist", b"data")
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::SigningKeyNotFound { .. }));
    }

    /// AC6: `FileBackend` is not a touch device — it must never advertise
    /// `presence_per_use`, including for the signing path. Since it does not
    /// implement `PresenceCapableBackend`, `get_backend_capabilities` falls
    /// back to `BackendCapabilities::none()`, and a `Sign`-operation grant
    /// minted against it can only ever reflect host-approval, never a
    /// backend-enforced fresh touch.
    #[tokio::test]
    async fn file_backend_signing_path_never_claims_presence_per_use() {
        use crate::backend::{
            PresenceOperation, get_backend_capabilities, is_presence_capable_backend,
        };

        let host = make_test_host();
        let backend = FileBackend::new(host);

        assert!(!is_presence_capable_backend(&backend));

        let capabilities = get_backend_capabilities(&backend).await.unwrap();
        assert!(!capabilities.presence_per_use);
        assert!(!capabilities.enforces(PresenceOperation::Sign));
    }
}
