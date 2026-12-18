//! Encrypted file fallback backend.
//!
//! Stores secrets encrypted with AES-256-GCM. Each secret is stored as an
//! individual encrypted file under the configured directory, or `<config_dir>/file/`
//! by default. A protected 32-byte key in that directory encrypts the entries.
//!
//! Encrypted file format (all parts base64-encoded, colon-separated):
//!   `v2:<iv>:<authTag>:<ciphertext>`, with the entry id as associated data.
//! The first format, `<iv>:<authTag>:<ciphertext>`, is read only by `migrate`.

use crate::SecretValue;
use crate::backend::signing_store;
use crate::backend::types::{
    HostPlatform, ListableBackend, Platform, SecretBackend, SigningBackend,
};
use crate::config::{ValidatedBackendConfigs, validate_backend_configs};
use crate::errors::VaultError;
use crate::types::{BackendConfig, SigningAlgorithm, SigningPublicKey};
use crate::util::persistent_key::{
    self, ForeignRecords, KEY_FILE_MAX_BYTES, Links, Publication, RECORD_MAX_BYTES, SealedDir,
    SealedRecords, open_key_for_write_unless_sealed, read_key_with,
};
#[cfg(test)]
use base64ct::{Base64, Encoding};
use std::collections::HashSet;
use std::fmt::Write;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vaultkeeper_store_format as store_format;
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
/// Persistent legacy-suppression suffix shared with the TypeScript backend.
/// A marker is never an encrypted record, so it never counts as one sealed
/// under the store's key.
const DELETED_ENTRY_SUFFIX: &str = ".del";
/// Versioned payload of a legacy-suppression marker. Never ciphertext.
const DELETED_ENTRY_MARKER: &[u8] = b"vaultkeeper:file-deleted:v1\n";
const GCM_IV_BYTES: usize = 12;
const GCM_KEY_BYTES: usize = 32;

/// Validates the configuration supplied to the file backend and exposes its
/// ordered backend entries. Configs embedded in a larger schema can enforce
/// that schema before returning entries. Standalone callers can pass a slice
/// directly to [`FileBackend::from_backend_configs`].
pub trait FileBackendConfig {
    /// Return the ordered entries after checking the input's invariants.
    fn file_backend_entries(&self) -> Result<ValidatedBackendConfigs<'_>, VaultError>;
}

impl FileBackendConfig for ValidatedBackendConfigs<'_> {
    fn file_backend_entries(&self) -> Result<ValidatedBackendConfigs<'_>, VaultError> {
        Ok(*self)
    }
}

/// Configs held by a reference or smart pointer have the same validation as their target.
impl<T: Deref + ?Sized> FileBackendConfig for T
where
    T::Target: FileBackendConfig,
{
    fn file_backend_entries(&self) -> Result<ValidatedBackendConfigs<'_>, VaultError> {
        self.deref().file_backend_entries()
    }
}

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

mod migration;

pub use migration::MigrationReport;

#[cfg(test)]
impl FileBackend {
    /// Check that every secret in the store decrypts under its id, returning
    /// nothing. This reads each entry and discards the plaintext, so it proves
    /// the store opens without anything consuming the secrets.
    ///
    /// # Errors
    ///
    /// The first entry that is missing, malformed, in an older format, or that
    /// fails authentication.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn verify_all(&self) -> Result<usize, VaultError> {
        let ids = self.list().await?;
        for id in &ids {
            let path = self.entry_path(id).await?;
            let bytes = self
                .read_if_present(&path)
                .await?
                .ok_or_else(|| secret_not_found(id))?;
            let key = self.read_store_key(&path).await?;
            let text = std::str::from_utf8(&bytes).map_err(|_| VaultError::Decryption {
                message: "Encrypted file is not valid UTF-8".to_string(),
                path: path.display().to_string(),
            })?;
            store_format::verify_entry(&key, id, text).map_err(|e| VaultError::Decryption {
                message: format!("Entry failed verification: {e}"),
                path: path.display().to_string(),
            })?;
        }
        Ok(ids.len())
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
    /// separate storage unaffected by this setting. The configuration source
    /// validates its schema before the backend selects a directory.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when `config` violates a configuration invariant.
    pub fn from_config(
        host: Arc<dyn HostPlatform>,
        config: &(impl FileBackendConfig + ?Sized),
    ) -> Result<Self, VaultError> {
        let storage_dir = config
            .file_backend_entries()?
            .entries
            .iter()
            .find(|backend| backend.enabled && backend.backend_type == "file")
            .and_then(|backend| backend.path.as_ref())
            .map(PathBuf::from);
        Ok(Self { host, storage_dir })
    }

    /// Configure a file backend from ordered backend entries alone. The first
    /// enabled file entry supplies the directory, with the host default when
    /// that entry has no path or no file entry is enabled.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] if the list or any entry is structurally invalid.
    pub fn from_backend_configs(
        host: Arc<dyn HostPlatform>,
        backends: &[BackendConfig],
    ) -> Result<Self, VaultError> {
        Self::from_config(host, &validate_backend_configs(backends)?)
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

    /// Return the legacy-suppression marker for `id` in the current directory.
    /// One marker covers every filename (`.sec` and `.enc`) the id may have.
    fn deletion_path(&self, id: &str) -> PathBuf {
        let safe_id = hex_encode(id.as_bytes());
        self.storage_dir()
            .join(format!("{safe_id}{DELETED_ENTRY_SUFFIX}"))
    }

    /// Return the pre-#99 lookup paths for `id` (secret-only name first) when
    /// the embedding host shares that location with another VaultKeeper
    /// implementation. A configured storage path never consults it.
    fn legacy_entry_paths(&self, id: &str) -> Option<[PathBuf; 2]> {
        if self.storage_dir.is_some() {
            return None;
        }
        self.host.legacy_file_store_dir().map(|storage_dir| {
            let safe_id = hex_encode(id.as_bytes());
            [
                storage_dir.join(format!("{safe_id}{SECRET_ONLY_SUFFIX}")),
                storage_dir.join(format!("{safe_id}{SECRET_SUFFIX}")),
            ]
        })
    }

    /// Determine whether current and legacy directories name one store.
    /// Alias detection prevents a marker-plus-unlink sequence from erasing a
    /// replacement written through the other directory name.
    async fn legacy_storage_is_current(&self, legacy_dir: &Path) -> bool {
        let current_dir = self.storage_dir();
        if self.same_location(legacy_dir, &current_dir) {
            return true;
        }
        match (
            self.host.canonicalize_path(&current_dir).await,
            self.host.canonicalize_path(legacy_dir).await,
        ) {
            (Ok(Some(current)), Ok(Some(legacy))) => self.same_location(&current, &legacy),
            _ => false,
        }
    }

    /// Attempt one unlink and distinguish a genuine absence from a failure.
    /// Unlinking never follows a symbolic link at the final component. A
    /// regular record with another name cannot be retired by unlinking only this one.
    async fn delete_entry_if_present(&self, entry_path: &Path) -> Result<bool, VaultError> {
        self.check_record_links(entry_path).await?;
        match self.host.delete_file(entry_path).await {
            Ok(()) => Ok(true),
            Err(delete_error) => match self.host.file_exists(entry_path).await {
                Ok(false) => Ok(false),
                Ok(true) | Err(_) => Err(delete_error),
            },
        }
    }

    /// Suppress the legacy fallback for `id` for every reader.
    async fn publish_deletion_marker(&self, id: &str) -> Result<(), VaultError> {
        let deletion_path = self.deletion_path(id);
        // Readers test only that the marker name is occupied (by metadata,
        // never following it), so any existing entry, even a directory a
        // rename could not replace, already suppresses the legacy copy.
        if self.host.file_exists(&deletion_path).await? {
            return Ok(());
        }
        self.ensure_storage_dir().await?;
        self.publish_file(&deletion_path, DELETED_ENTRY_MARKER)
            .await
    }

    /// A current entry that is a link is never followed or removed. Before
    /// refusing, suppress (and where possible unlink) the legacy copy so that
    /// removing the link cannot expose the retired value in its place.
    async fn refuse_linked_entry_with_legacy(
        &self,
        current: &Path,
        id: &str,
        legacy_paths: &[PathBuf; 2],
        refusal: VaultError,
    ) -> Result<(), VaultError> {
        self.publish_deletion_marker(id).await?;
        // Best effort: the marker already suppresses the legacy copy, and the
        // retry the refusal asks for reports any remaining legacy failure.
        let _ = self.delete_legacy_entries(current, id, legacy_paths).await;
        Err(linked_entry_delete_error(refusal))
    }

    /// Whether the legacy store holds a live or recoverable copy. Metadata only.
    async fn legacy_entry_exists(
        &self,
        id: &str,
        paths: &[PathBuf; 2],
    ) -> Result<bool, VaultError> {
        for path in paths {
            if self.host.file_exists(path).await? {
                return Ok(true);
            }
        }
        let directory = paths[0].parent().unwrap_or_else(|| Path::new("."));
        Ok(!self
            .backups_for_deletion(directory, id, false)
            .await?
            .is_empty())
    }

    /// Unlink every legacy filename for `id`, the established name first.
    ///
    /// Unlike current-store deletion, legacy names are not classified for
    /// signing ownership: the legacy directory is never a native signing
    /// directory (identities live under `<config_dir>/signing`, and hosts
    /// grant the legacy store only for the machine-default config directory,
    /// whose signing directory is not `$HOME/.vaultkeeper/file`), and the
    /// pre-#99 TypeScript backend wrote only secrets there. Every `<hex>.enc`
    /// or `<hex>.sec` for `id` in it is therefore a retired secret. The
    /// TypeScript backend classifies only because it shares its deletion
    /// helper with the current store.
    async fn delete_legacy_entries(
        &self,
        current: &Path,
        id: &str,
        paths: &[PathBuf; 2],
    ) -> Result<(), VaultError> {
        let original = paths[0].parent().unwrap_or_else(|| Path::new("."));
        let resolved = self.host.canonicalize_path(original).await?;
        let directory = resolved.as_deref().unwrap_or(original);
        if directory == current {
            return Ok(());
        }
        // A configured store can independently migrate the legacy directory.
        // Join its lock before removing any entry or recovery copy there.
        if !self.host.file_exists(directory).await? && !self.legacy_entry_exists(id, paths).await? {
            return Ok(());
        }
        self.with_file_writer(directory, async {
            let backups = self.backups_for_deletion(directory, id, true).await?;
            for path in paths.iter().rev() {
                let entry = directory.join(path.file_name().unwrap_or_default());
                self.delete_entry_if_present(&entry).await?;
            }
            for backup in backups {
                self.remove_migration_backup(&backup).await?;
            }
            Ok(())
        })
        .await
    }

    /// Remove the selected current entry, retiring an older established-name
    /// copy first. A concurrent removal of the selected entry is success.
    async fn delete_current(
        &self,
        layout: &StorageLayout,
        id: &str,
        entry_path: &Path,
    ) -> Result<(), VaultError> {
        let legacy = layout.entry_path(id, SECRET_SUFFIX);
        if entry_path != legacy && layout.signing == SigningOverlap::Shared {
            self.delete_replaced_shared_entry(&legacy).await?;
        } else if entry_path != legacy {
            match self.legacy_entry(&legacy, layout).await? {
                LegacyEntry::Secret => {
                    // A write under the previous layout could leave two versions.
                    // Delete the older copy first so a failed delete preserves the
                    // current value and a successful one cannot expose a stale value.
                    self.delete_entry_if_present(&legacy).await?;
                }
                LegacyEntry::Reserved => {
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
        self.delete_entry_if_present(entry_path).await?;
        Ok(())
    }

    /// Retire the established entry beside a `.sec` in the live signing
    /// directory. A positive secret proof permits removal; ambiguous envelopes
    /// require usable signing key state before ownership can be ruled out.
    async fn delete_replaced_shared_entry(&self, legacy: &Path) -> Result<(), VaultError> {
        self.ensure_unaliased(legacy).await?;
        if let Some(data) = self.read_if_present(legacy).await? {
            let envelope = std::str::from_utf8(&data).ok();
            let signing = if let Some(envelope) =
                envelope.filter(|value| EncryptedEntry::parse(value).is_ok())
            {
                if authenticates_secret_envelope(self.host.as_ref(), legacy, envelope)
                    .await
                    .unwrap_or(false)
                {
                    false
                } else {
                    signing_store::authenticates_for_delete(self.host.as_ref(), envelope).await?
                }
            } else {
                false
            };
            if signing {
                return Ok(());
            }
            self.delete_entry_if_present(legacy)
                .await
                .map_err(|error| {
                    if is_hard_link_refusal(&error) {
                        return error;
                    }
                    let code = match &error {
                        VaultError::Filesystem { code, .. } => code.clone(),
                        _ => None,
                    };
                    VaultError::Filesystem {
                        message: format!(
                            "Failed to delete older secret file at {}: {error}. Check the file and directory permissions and retry deletion.",
                            legacy.display()
                        ),
                        path: legacy.display().to_string(),
                        permission: "write".to_string(),
                        code,
                    }
                })?;
        }
        Ok(())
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
        let Some(key) = read_proving_key(self.host.as_ref(), &key_path).await? else {
            return Ok(false);
        };
        // An entry bound to an id cannot be proven under a name that carries none.
        let Some(id) = entry_id_from_path(path) else {
            return Ok(entry.version() < 2 && entry.decrypt(&key, "").is_ok());
        };
        Ok(entry.decrypt(&key, &id).is_ok())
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
            Links::Refuse,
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
        read_key_with(self.host.as_ref(), &key_path, Links::Refuse).await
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
    ///
    /// The stage is reserved with the host's no-replace creation, so a name
    /// collision with another publication retries instead of truncating that
    /// writer's stage, and cleanup only ever removes a stage this call owns.
    ///
    /// The stage is first given a dotted name, which directory listings hide.
    /// Where the host reports that name too long, as in a directory near the
    /// platform path limit, it falls back to a compact undotted name no longer
    /// than the destination's own name, mirroring the TypeScript library's
    /// `openStage`. A compact name can be as short as 24 random bits, so it is
    /// used only where the host creates stages without replacement: on a host
    /// with only best-effort reservation the original `ENAMETOOLONG` error is
    /// reported instead (#468).
    async fn publish_file(&self, path: &Path, content: &[u8]) -> Result<(), VaultError> {
        self.publish_with_stage(path, content, None, RecordBeforeWrite::Ordinary)
            .await
    }

    /// Reserve a private name on the destination filesystem. Migration puts
    /// its stages in the recovery directory so retries and deletes can retire
    /// copies left by interrupted publication.
    async fn publish_with_stage(
        &self,
        path: &Path,
        content: &[u8],
        stage_dir: Option<&Path>,
        expected: RecordBeforeWrite<'_>,
    ) -> Result<(), VaultError> {
        let destination_len = path.file_name().map_or(0, |name| name.len());
        // The error that refused the ordinary stage name, once one has.
        let mut too_long: Option<VaultError> = None;
        for _ in 0..STAGE_ATTEMPTS {
            let compact = too_long.is_some();
            let name = if compact {
                compact_stage_name(destination_len)?
            } else {
                stage_name()?
            };
            let temp = stage_dir.map_or_else(|| path.with_file_name(&name), |dir| dir.join(&name));
            match self
                .publish_stage(&temp, path, content, compact, expected)
                .await
            {
                Ok(StageOutcome::Published) => return Ok(()),
                Ok(StageOutcome::Occupied) => {}
                Ok(StageOutcome::NameTooLong(error)) => {
                    if compact {
                        return Err(error);
                    }
                    too_long = Some(error);
                }
                // Only compact names refuse best-effort reservation, and only
                // after the ordinary name was refused; report that refusal.
                Ok(StageOutcome::BestEffortOnly(error)) => return Err(too_long.unwrap_or(error)),
                Err(error) => return Err(error),
            }
        }
        Err(VaultError::Filesystem {
            message: format!("Failed to reserve a unique stage beside {}", path.display()),
            path: path.display().to_string(),
            permission: "write".to_string(),
            code: Some("EEXIST".to_string()),
        })
    }

    /// Reserve `temp`, write `content` to it, and rename it over `path`.
    /// An error before the reservation succeeds leaves nothing behind.
    /// With `exclusive_only`, a host without no-replace creation is refused
    /// rather than given a best-effort reservation.
    async fn publish_stage(
        &self,
        temp: &Path,
        path: &Path,
        content: &[u8],
        exclusive_only: bool,
        expected: RecordBeforeWrite<'_>,
    ) -> Result<StageOutcome, VaultError> {
        let reserved = match self.host.write_file_if_absent(temp, content, 0o600).await {
            // The host leaves the destination untouched on failure, so
            // only a reserved stage needs cleanup.
            Ok(reserved) => Ok(reserved),
            Err(error @ VaultError::LockingNotSupported { .. }) if exclusive_only => {
                return Ok(StageOutcome::BestEffortOnly(error));
            }
            Err(VaultError::LockingNotSupported { .. }) => {
                self.reserve_stage_best_effort(temp, content).await
            }
            Err(error) => Err(error),
        };
        match reserved {
            Ok(true) => {
                self.rename_owned_stage(temp, path, expected).await?;
                Ok(StageOutcome::Published)
            }
            Ok(false) => Ok(StageOutcome::Occupied),
            Err(error) if is_name_too_long(&error) => Ok(StageOutcome::NameTooLong(error)),
            Err(error) => Err(error),
        }
    }

    /// Reserve `temp` on a host without no-replace creation, reporting
    /// whether this call holds it with `content`.
    ///
    /// This narrows, but cannot close, the window in which two writers that
    /// picked the same name both believe they hold it: between this call's
    /// re-read and its rename, another writer can still overwrite the stage.
    /// The 64 random bits of an ordinary stage name keep that collision
    /// negligible, which is why compact names are never used here.
    async fn reserve_stage_best_effort(
        &self,
        temp: &Path,
        content: &[u8],
    ) -> Result<bool, VaultError> {
        // Never overwrite a stage seen as occupied.
        if self.host.file_exists(temp).await? {
            return Ok(false);
        }
        if let Err(error) = self.host.write_file(temp, content, 0o600).await {
            // A failed write can still create or partially fill
            // the stage (e.g. ENOSPC); never leave it behind.
            let _ = self.host.delete_file(temp).await;
            return Err(error);
        }
        // Another writer that probed the same name before this write landed
        // may have overwritten it. Publishing that stage would put the other
        // writer's ciphertext under this destination, so treat a stage whose
        // bytes changed, or that is already gone (the other writer published
        // it), as occupied and try a fresh name.
        match self.host.read_file(temp).await {
            Ok(staged) => Ok(staged == content),
            Err(VaultError::Filesystem {
                code: Some(code), ..
            }) if code == "ENOENT" => Ok(false),
            // Unverifiable: never publish it. It may now be the other
            // writer's stage, so do not remove it either.
            Err(error) => Err(error),
        }
    }

    /// Publish a stage this operation created, removing it if the rename fails.
    async fn rename_owned_stage(
        &self,
        stage_path: &Path,
        target_path: &Path,
        expected: RecordBeforeWrite<'_>,
    ) -> Result<(), VaultError> {
        let check = match expected {
            RecordBeforeWrite::Exact(bytes) => {
                self.require_ciphertext(target_path, bytes).await.map(drop)
            }
            RecordBeforeWrite::Ordinary
                if target_path
                    .extension()
                    .is_some_and(|ext| ext == "enc" || ext == "sec") =>
            {
                self.check_record_links(target_path).await
            }
            // Sentinels and suppression markers carry no secret data.
            RecordBeforeWrite::Ordinary => Ok(()),
        };
        let renamed = match check {
            Ok(()) => self.host.rename_file(stage_path, target_path).await,
            Err(error) => Err(error),
        };
        match renamed {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = self.host.delete_file(stage_path).await;
                Err(error)
            }
        }
    }

    /// Inspect record links without reading ciphertext or following a symlink.
    /// Non-regular leaves retain the caller's existing selection and cleanup policy.
    async fn check_record_links(&self, path: &Path) -> Result<(), VaultError> {
        match self.host.read_regular_file(path, 0).await {
            Ok(_) => Ok(()),
            Err(VaultError::Filesystem {
                code: Some(code), ..
            }) if matches!(code.as_str(), "ENOENT" | "EFBIG" | "ELOOP") => Ok(()),
            Err(error) if is_hard_link_refusal(&error) => Err(error),
            Err(error) => match self.host.file_exists(path).await {
                Ok(false) => Ok(()),
                _ => Err(error),
            },
        }
    }

    /// An existence probe can establish absence. If it fails, the original
    /// read error remains the most relevant diagnostic.
    ///
    /// The read never follows a link and never blocks on a special file
    /// (see [`HostPlatform::read_regular_file`]): the alias check before it
    /// cannot stop a writer of the directory from swapping in a link or FIFO
    /// afterward, so the entry is checked again through the opened handle.
    async fn read_if_present(&self, path: &Path) -> Result<Option<Vec<u8>>, VaultError> {
        match self.host.read_regular_file(path, RECORD_MAX_BYTES).await {
            Ok(data) => Ok(Some(data)),
            Err(read_err) => match self.host.file_exists(path).await {
                Ok(false) => Ok(None),
                Ok(true) | Err(_) => Err(read_err),
            },
        }
    }
}

/// Collision retries for a stage name.
const STAGE_ATTEMPTS: usize = 8;

/// The destination condition a transaction still needs to satisfy with its
/// replacement staged. Migration holds the store lock across the check and rename.
#[derive(Clone, Copy)]
enum RecordBeforeWrite<'a> {
    /// Ordinary stores can replace the selected record after its link check.
    Ordinary,
    /// Only replace an entry whose original or just-published bytes still match.
    Exact(&'a [u8]),
}

/// Result of one attempt to publish through a candidate stage name.
enum StageOutcome {
    Published,
    /// Another writer holds the candidate; try a different name.
    Occupied,
    /// The host refused the candidate name as too long; nothing was created.
    NameTooLong(VaultError),
    /// The host offers only best-effort reservation, which a compact name is
    /// too short to use safely; nothing was created.
    BestEffortOnly(VaultError),
}

/// A fresh ordinary stage name: short and dotted, so it stays within an
/// entry's path budget, directory listings hide it, and it can never be
/// mistaken for a key, entry, marker, or sentinel.
fn stage_name() -> Result<String, VaultError> {
    Ok(format!(".{}.t", hex_encode(&random_bytes::<8>()?)))
}

/// Longest compact stage name, in hex digits (128 random bits).
const MAX_COMPACT_STAGE_LEN: usize = 32;

/// A fresh compact stage name for a destination whose final component is
/// `destination_len` bytes long.
///
/// The name is lowercase hex with no dot, as long as the destination's own
/// name (up to [`MAX_COMPACT_STAGE_LEN`]), so it fits wherever the destination
/// fits while keeping as many random bits as that allows: the shortest entry
/// name (`61.enc`) still gets six digits (24 bits). Having no dot,
/// it cannot alias `.key`, `.k.r`, the `.vkl` publication lock, the `.keep`
/// sentinel, or a suffixed entry.
fn compact_stage_name(destination_len: usize) -> Result<String, VaultError> {
    let len = destination_len.min(MAX_COMPACT_STAGE_LEN);
    let mut name = hex_encode(&random_bytes::<{ MAX_COMPACT_STAGE_LEN / 2 }>()?);
    name.truncate(len.max(1));
    Ok(name)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|e| VaultError::Other(format!("Failed to generate file name: {e}")))?;
    Ok(bytes)
}

/// Whether the host refused a path because it, or one of its components, is
/// longer than the platform allows.
fn is_name_too_long(error: &VaultError) -> bool {
    matches!(error, VaultError::Filesystem { code: Some(code), .. } if code == "ENAMETOOLONG")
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

/// A multi-name inode refusal is distinct from a symlink refusal.
/// The host has positively observed multiple names for this inode.
fn is_hard_link_refusal(error: &VaultError) -> bool {
    matches!(error, VaultError::Filesystem { code: Some(code), .. } if code == "EMLINK")
}
/// Whether `error` is the symlink refusal for one of `id`'s current entries.
fn is_linked_entry_refusal(error: &VaultError, layout: &StorageLayout, id: &str) -> bool {
    let VaultError::Filesystem {
        path,
        code: Some(code),
        ..
    } = error
    else {
        return false;
    };
    code == "ELOOP"
        && [SECRET_ONLY_SUFFIX, SECRET_SUFFIX]
            .iter()
            .any(|suffix| *path == layout.entry_path(id, suffix).display().to_string())
}

/// Tell the caller how to finish a delete refused at a linked current entry.
fn linked_entry_delete_error(refusal: VaultError) -> VaultError {
    match refusal {
        VaultError::Filesystem {
            path,
            permission,
            code,
            ..
        } => VaultError::Filesystem {
            message: format!(
                "Refusing to delete the file store entry at {path}: it is not a regular file in the store directory. Remove the link, then run delete again."
            ),
            path,
            permission,
            code,
        },
        other => other,
    }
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
        let Ok(Some(data)) =
            persistent_key::read_if_present_with(host, path, Links::Refuse, RECORD_MAX_BYTES).await
        else {
            return false;
        };
        is_proven_signing_envelope(host, &data).await
    }
}

/// Look for positive signing ownership under either wrapping key without
/// repairing state. A failure to read one key does not rule out the other.
async fn is_proven_signing_envelope(host: &dyn HostPlatform, data: &[u8]) -> bool {
    let Ok(envelope) = std::str::from_utf8(data) else {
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
    let Some(key) = read_proving_key(host, &key_path).await? else {
        return Ok(false);
    };
    if key.len() != GCM_KEY_BYTES {
        return Ok(false);
    }
    // An entry bound to an id cannot be proven under a name that carries none.
    let Some(id) = entry_id_from_path(path) else {
        return Ok(entry.version() < 2 && entry.decrypt(&key, "").is_ok());
    };
    Ok(entry.decrypt(&key, &id).is_ok())
}

/// Read a store `.key` only to prove an entry's ownership, never through a
/// link. A missing key, or one too large to be key material, proves nothing
/// (`None`); any other failure propagates.
async fn read_proving_key(
    host: &dyn HostPlatform,
    key_path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    match persistent_key::read_if_present_with(host, key_path, Links::Refuse, KEY_FILE_MAX_BYTES)
        .await
    {
        Ok(Some(bytes)) => {
            let bytes = Zeroizing::new(bytes);
            match persistent_key::decode_key_file(
                &host.key_unlock(),
                &bytes,
                &key_path.display().to_string(),
            ) {
                Ok(key) => Ok(Some(key)),
                // Malformed key material proves nothing.
                Err(VaultError::Decryption { .. }) => Ok(None),
                Err(err) => Err(err),
            }
        }
        Ok(None) => Ok(None),
        Err(err) if has_fs_code(&err, "EFBIG") => Ok(None),
        Err(err) => Err(err),
    }
}

/// Whether `err` is a [`VaultError::Filesystem`] with `code`.
fn has_fs_code(err: &VaultError, code: &str) -> bool {
    matches!(err, VaultError::Filesystem { code: Some(actual), .. } if actual == code)
}

// A host that cannot read without following links (code `ENOTSUP`, see
// `HostPlatform::read_regular_file`) cannot list the store at all: such an
// error is propagated rather than treated as one unreadable entry, which
// would silently omit every entry from `list`.
use persistent_key::is_unsupported_read;

/// Seal the original secret bytes in the existing versioned file envelope.
fn encrypt_gcm(key: &[u8], id: &str, plaintext: &[u8]) -> Result<String, VaultError> {
    let mut iv = [0u8; GCM_IV_BYTES];
    getrandom::fill(&mut iv)
        .map_err(|e| VaultError::Other(format!("Failed to generate IV: {e}")))?;
    store_format::encrypt_entry(key, id, plaintext, iv)
        .map_err(|e| VaultError::Other(format!("Encryption failed: {e}")))
}

/// A structurally valid entry envelope (version 1 or 2). Format validation
/// needs no keys and does not establish ownership.
struct EncryptedEntry(store_format::Envelope);

impl EncryptedEntry {
    /// Decode and validate the on-disk representation before consulting key state.
    fn parse(encoded: &str) -> Result<Self, VaultError> {
        store_format::Envelope::parse(encoded)
            .map(Self)
            .map_err(|e| match e {
                store_format::FormatError::Malformed(why) => {
                    VaultError::Other(format!("Invalid encrypted file format: {why}"))
                }
                other => VaultError::Other(other.to_string()),
            })
    }

    /// The format version of this entry.
    fn version(&self) -> u32 {
        self.0.version()
    }

    /// Authenticate and decrypt as the entry stored under `id`, clearing
    /// plaintext even for ownership probes that only use the result.
    fn decrypt(&self, key: &[u8], id: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.0
            .decrypt(key, id)
            .map_err(|e| VaultError::Other(format!("Decryption failed: {e}")))
    }
}

/// Decrypt an entry stored under `id` after validating its envelope.
#[cfg(test)]
fn decrypt_gcm(key: &[u8], id: &str, encoded: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    EncryptedEntry::parse(encoded)?.decrypt(key, id)
}

/// The secret id an entry file is stored under: the hex-encoded id before the
/// first `.` of its file name. `None` when the name is not an entry name.
fn entry_id_from_path(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let (stem, _) = name.split_once('.')?;
    String::from_utf8(hex_decode(stem).ok()?).ok()
}

/// Whether `data` is a well-formed entry envelope (version 1 or 2). Anything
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

    async fn store(&self, id: &str, secret: &SecretValue) -> Result<(), VaultError> {
        self.ensure_storage_dir().await?;
        let layout = self.storage_layout().await?;
        self.with_file_writer(&layout.directory, async {
            let entry_path = self.select_entry(&layout, id).await?;
            self.check_record_links(&entry_path).await?;
            let key = self.open_key_for_store(&layout, &entry_path).await?;
            let encrypted = encrypt_gcm(&key, id, secret.as_bytes())?;
            self.publish_file(&entry_path, encrypted.as_bytes()).await
        })
        .await
    }

    async fn retrieve(&self, id: &str) -> Result<SecretValue, VaultError> {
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
        let entry = EncryptedEntry::parse(&encoded).map_err(|e| VaultError::Decryption {
            message: format!("Failed to read secret: {e}"),
            path: entry_path.display().to_string(),
        })?;
        if entry.version() < store_format::CURRENT_VERSION {
            return Err(VaultError::Decryption {
                message:
                    "The secret is stored in an older file store format. Run `vaultkeeper migrate --offline` \
                          before reading it"
                        .to_string(),
                path: entry_path.display().to_string(),
            });
        }
        entry
            .decrypt(&key, id)
            .map(SecretValue::from)
            .map_err(|e| VaultError::Decryption {
                message: format!("Failed to decrypt secret: {e}"),
                path: entry_path.display().to_string(),
            })
    }

    async fn delete(&self, id: &str) -> Result<(), VaultError> {
        let layout = self.storage_layout().await?;
        self.with_file_writer(&layout.directory, async {
            let backups = self
                .backups_for_deletion(&layout.directory, id, true)
                .await?;
            match self.delete_secret(&layout, id).await {
                Ok(()) => {}
                Err(VaultError::SecretNotFound { .. }) if !backups.is_empty() => {}
                Err(error) => return Err(error),
            }
            for backup in backups {
                self.remove_migration_backup(&backup).await?;
            }
            Ok(())
        })
        .await
    }

    async fn exists(&self, id: &str) -> Result<bool, VaultError> {
        let entry_path = self.entry_path(id).await?;
        self.host.file_exists(&entry_path).await
    }
}

impl FileBackend {
    /// Retire the primary and any fallback names while registered as a writer
    /// of the primary directory.
    async fn delete_secret(&self, layout: &StorageLayout, id: &str) -> Result<(), VaultError> {
        let legacy_paths = match (
            self.legacy_entry_paths(id),
            self.host.legacy_file_store_dir(),
        ) {
            (Some(paths), Some(legacy_dir))
                if !self.legacy_storage_is_current(legacy_dir).await =>
            {
                Some(paths)
            }
            _ => None,
        };
        let entry_path = match self.select_entry(layout, id).await {
            Ok(entry_path) => entry_path,
            Err(error) => {
                return match legacy_paths {
                    Some(paths) if is_linked_entry_refusal(&error, layout, id) => {
                        self.refuse_linked_entry_with_legacy(&layout.directory, id, &paths, error)
                            .await
                    }
                    _ => Err(error),
                };
            }
        };
        // Refuse the selected record before retiring a shadow or fallback copy.
        self.check_record_links(&entry_path).await?;
        let legacy_paths = match legacy_paths {
            Some(paths) => paths,
            None => {
                if !self.host.file_exists(&entry_path).await? {
                    return Err(secret_not_found(id));
                }
                return self.delete_current(layout, id, &entry_path).await;
            }
        };

        // Snapshot both locations before mutating either. A store that creates
        // a previously absent current entry after this point is newer and must
        // survive this delete.
        let current_exists = self.host.file_exists(&entry_path).await?;
        let legacy_exists = match self.legacy_entry_exists(id, &legacy_paths).await {
            Ok(exists) => exists,
            Err(legacy_error) => {
                // A broken legacy store (EACCES, ENOTDIR, ...) cannot make the
                // requested id unrevocable. The marker suppresses any legacy
                // copy for every reader, so the current entry is removed and
                // the legacy failure is then surfaced: the id is no longer
                // retrievable, but a copy may remain on disk and the caller
                // must learn that cleanup was incomplete. If the marker cannot
                // be published, the current entry is left untouched so the
                // delete stays retryable without exposing the retired value.
                self.publish_deletion_marker(id).await?;
                if current_exists {
                    self.delete_current(layout, id, &entry_path).await?;
                }
                return Err(legacy_error);
            }
        };
        if !current_exists && !legacy_exists {
            return Err(secret_not_found(id));
        }

        // Without a current entry, the persistent marker suppresses only the
        // legacy location. Any concurrent current entry remains authoritative
        // regardless of whether it was published before or after the marker.
        let marker_published = !current_exists;
        if marker_published {
            self.publish_deletion_marker(id).await?;
        }

        // Retire fallback first so the current credential remains visible until
        // its own unlink and fallback can never resurface between the two.
        if let Err(legacy_error) = self
            .delete_legacy_entries(&layout.directory, id, &legacy_paths)
            .await
        {
            // A legacy unlink failure must not leave the requested id
            // retrievable. Suppress the legacy copy durably, remove the
            // current entry this delete owns, then report the failure.
            if !marker_published {
                self.publish_deletion_marker(id).await?;
                self.delete_current(layout, id, &entry_path).await?;
            }
            return Err(legacy_error);
        }

        if current_exists {
            self.delete_current(layout, id, &entry_path).await?;
        }
        Ok(())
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
/// Private material never enters `keys.enc` or `sign_for_key` output. Only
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
    async fn signing_suites(&self) -> Result<Vec<SigningAlgorithm>, VaultError> {
        Ok(vec![SigningAlgorithm::MlDsa87])
    }

    async fn generate_signing_key(
        &self,
        id: &str,
        algorithm: SigningAlgorithm,
    ) -> Result<(), VaultError> {
        super::types::require_signing_suite(algorithm, &self.signing_suites().await?)?;
        let layout = self.storage_layout().await?;
        let enrollment = signing_store::generate_signing_key(self.host.as_ref(), id, algorithm);
        if layout.signing == SigningOverlap::Shared {
            // Enrollment can write an established name in a shared store.
            self.with_file_writer(&layout.directory, enrollment).await
        } else {
            enrollment.await
        }
    }

    async fn get_public_key(&self, id: &str) -> Result<SigningPublicKey, VaultError> {
        signing_store::get_public_key(self.host.as_ref(), id).await
    }

    async fn sign_for_key(
        &self,
        id: &str,
        kid: &str,
        algorithm: SigningAlgorithm,
        data: &[u8],
    ) -> Result<crate::CustodyOutcome<Vec<u8>>, VaultError> {
        signing_store::sign_for_key(self.host.as_ref(), id, kid, algorithm, data)
            .await
            .map(crate::CustodyOutcome::new)
    }
}

impl FileBackend {
    /// Whether a secret-only entry names a secret. An entry that is gone, a
    /// symbolic link, multiply linked file or special file such as a FIFO
    /// is omitted, as in the TypeScript backend. Inspect the leaf
    /// without opening its ciphertext (see
    /// [`HostPlatform::read_regular_file`]). One that exists but cannot be
    /// read (for example, permission denied, or larger than the entry cap)
    /// is still listed, as the TypeScript backend lists it, so its retrieval
    /// reports the real failure. A host that cannot read without following
    /// links (`ENOTSUP`) fails the listing, as does a failure to probe the
    /// entry's existence.
    ///
    /// Only presence matters here. With a zero-byte cap the host checks
    /// the leaf's type and link count before its size. `EFBIG` therefore
    /// establishes that a non-empty regular file passed the metadata
    /// checks. The host can make that decision without opening the file
    /// for reading.
    async fn secret_only_entry_present(&self, path: &Path) -> Result<bool, VaultError> {
        match self.host.read_regular_file(path, 0).await {
            Ok(_) => Ok(true),
            Err(VaultError::Filesystem {
                code: Some(code), ..
            }) if code == "EFBIG" => Ok(true),
            Err(VaultError::Filesystem {
                code: Some(code), ..
            }) if code == "ENOENT" || code == "ELOOP" || code == "EMLINK" => Ok(false),
            Err(err) if is_unsupported_read(&err) => Err(err),
            Err(_) => self.host.file_exists(path).await,
        }
    }

    /// Whether a listed established-name entry is a secret. Listing is
    /// best-effort per entry: an entry that disappears or cannot be read
    /// during traversal is skipped instead of failing the whole listing.
    /// A host that cannot read without following links (`ENOTSUP`) is not
    /// one unreadable entry, so that error fails the listing instead.
    async fn lists_legacy_entry(
        &self,
        filename: &str,
        layout: &StorageLayout,
    ) -> Result<bool, VaultError> {
        if layout.legacy_ownership == LegacyOwnership::SecretOnly {
            return Ok(true);
        }
        let path = layout.directory.join(filename);
        // Never through a link, and never blocking on a FIFO.
        let data = match self.host.read_regular_file(&path, RECORD_MAX_BYTES).await {
            Ok(data) => data,
            Err(err) if is_unsupported_read(&err) => return Err(err),
            Err(_) => return Ok(false),
        };
        // An entry whose ownership cannot be decided, for example because
        // the signing wrapping key is unreadable, stays reserved: listing
        // omits it, while store and delete still fail closed.
        match self.classify_legacy(&path, &data, layout).await {
            Ok(entry) => Ok(entry == LegacyEntry::Secret),
            Err(err) if is_unsupported_read(&err) => Err(err),
            Err(_) => Ok(false),
        }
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
                && (!legacy || self.lists_legacy_entry(filename, &layout).await?)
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

    /// A pre-versioning envelope (`iv:tag:ciphertext`, no associated data), as
    /// signing identities and older secrets are stored.
    fn encrypt_legacy_envelope(key: &[u8], plaintext: &str) -> String {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        let iv = [9u8; GCM_IV_BYTES];
        let sealed = Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(Nonce::from_slice(&iv), plaintext.as_bytes())
            .unwrap();
        let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
        format!(
            "{}:{}:{}",
            Base64::encode_string(&iv),
            Base64::encode_string(tag),
            Base64::encode_string(ciphertext)
        )
    }

    /// An enabled file store with no explicit directory uses the host config directory.
    fn default_backend_entries() -> [BackendConfig; 1] {
        [BackendConfig {
            backend_type: "file".into(),
            enabled: true,
            plugin: None,
            path: None,
            options: None,
        }]
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let encrypted = encrypt_gcm(&key, "test-id", b"hello secret").unwrap();
        let decrypted = decrypt_gcm(&key, "test-id", &encrypted).unwrap();
        assert_eq!(decrypted.as_slice(), b"hello secret");
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let mut key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        getrandom::fill(&mut key1).unwrap();
        getrandom::fill(&mut key2).unwrap();
        let encrypted = encrypt_gcm(&key1, "test-id", b"secret").unwrap();
        assert!(decrypt_gcm(&key2, "test-id", &encrypted).is_err());
    }

    #[test]
    fn decrypt_invalid_format_fails() {
        let key = [0u8; 32];
        assert!(decrypt_gcm(&key, "test-id", "not:enough").is_err());
        assert!(decrypt_gcm(&key, "test-id", "single").is_err());
    }

    #[test]
    fn decrypt_rejects_wrong_iv_length() {
        let key = [0u8; 32];
        // IV too short (base64 of 4 bytes instead of 12)
        let short_iv = Base64::encode_string(&[0u8; 4]);
        let tag = Base64::encode_string(&[0u8; 16]);
        let ct = Base64::encode_string(b"data");
        let encoded = format!("{short_iv}:{tag}:{ct}");
        let err = decrypt_gcm(&key, "test-id", &encoded).unwrap_err();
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
        let err = decrypt_gcm(&key, "test-id", &encoded).unwrap_err();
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

    /// One-shot synchronization point for a deterministic filesystem race.
    /// The operation announces that it reached the selected gap, then waits
    /// until the test has completed the concurrent operation for that gap.
    struct OperationPause {
        reached: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }

    impl OperationPause {
        /// Create an unreached, unreleased operation pause.
        fn new() -> Self {
            Self {
                reached: tokio::sync::Notify::new(),
                resume: tokio::sync::Notify::new(),
            }
        }
    }

    /// Test double for `HostPlatform` that can simulate permission failures
    /// distinct from "file does not exist": paths added to `deny_read` /
    /// `deny_delete` still exist (so `file_exists` returns `true`) but their
    /// read/delete calls fail with a `VaultError::Filesystem`, mirroring what
    /// the real `NativeHostPlatform` produces for EACCES/EPERM. `deny_exists`
    /// separately simulates the exists-probe itself failing (e.g. EACCES
    /// stat'ing a parent directory).
    struct TestHost {
        files: Mutex<HashMap<PathBuf, Vec<u8>>>,
        /// Directory-scoped ownership within this in-memory filesystem.
        store_locks: Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>,
        /// Simulates a competing creator winning directory setup.
        store_setup_collisions: Mutex<usize>,
        config_dir: PathBuf,
        /// Unlock policy used by probes and key operations in this host.
        unlock: Mutex<crate::backend::KeyUnlock>,
        legacy_file_store_dir: Option<PathBuf>,
        supports_canonicalize: Mutex<bool>,
        deny_read: Mutex<HashSet<PathBuf>>,
        vanish_on_read: Mutex<HashSet<PathBuf>>,
        deny_delete: Mutex<HashSet<PathBuf>>,
        deny_exists: Mutex<HashSet<PathBuf>>,
        deny_list: Mutex<HashSet<PathBuf>>,
        deny_canonicalize: Mutex<HashSet<PathBuf>>,
        /// Listed entries whose link target is missing, as a dangling link is.
        dangling: Mutex<HashSet<PathBuf>>,
        platform: Platform,
        /// Links and junctions: a path that resolves somewhere else.
        aliases: Mutex<HashMap<PathBuf, PathBuf>>,
        /// Reads of secret entries (`.enc`/`.sec`) only.
        entry_read_count: Mutex<usize>,
        rename_count: Mutex<usize>,
        replacement_after_delete: Mutex<HashMap<PathBuf, Vec<u8>>>,
        insertion_after_delete: Mutex<HashMap<PathBuf, (PathBuf, Vec<u8>)>>,
        insertion_after_exists: Mutex<HashMap<PathBuf, (PathBuf, Vec<u8>)>>,
        /// One-shot actions run when `file_exists` probes a path, before it
        /// answers: other clients' operations interleaved at that point.
        #[allow(clippy::type_complexity)]
        before_exists: Mutex<HashMap<PathBuf, Box<dyn FnOnce(&TestHost) + Send>>>,
        /// One-shot pauses after a regular-file read has captured its bytes.
        /// These expose the read-to-mutation gap without changing the bytes
        /// returned to the operation being paused.
        after_regular_read: Mutex<HashMap<PathBuf, Arc<OperationPause>>>,
        /// One-shot pauses after a publication stage is ready but before its
        /// rename replaces the selected destination.
        fail_rename: std::sync::Mutex<HashSet<PathBuf>>,
        before_rename: Mutex<HashMap<PathBuf, Arc<OperationPause>>>,
        /// Number of upcoming stage reservations that find another writer's
        /// stage already occupying the chosen name.
        stage_collisions: Mutex<usize>,
        /// Model a host without no-replace creation.
        exclusive_unsupported: Mutex<bool>,
        /// Make a plain stage write fail after partially creating the file.
        fail_stage_write: Mutex<bool>,
        /// Refuse to create or probe names longer than this, as a directory
        /// near the platform path limit does.
        max_name_len: Mutex<Option<usize>>,
        /// Every stage name a reservation was attempted with, in order.
        stage_attempts: Mutex<Vec<String>>,
        /// Overwrite this many plain stage writes with another writer's
        /// bytes right after they land, as a writer racing the best-effort
        /// reservation of the same name would.
        clobber_stage_writes: Mutex<usize>,
        /// Remove this many plain stage writes right after they land, as a
        /// racing writer that overwrote and then published the stage would.
        vanish_stage_writes: Mutex<usize>,
        /// Refuse to read stages back, without an errno code.
        deny_stage_reads: Mutex<bool>,
        /// Model a host that cannot read without following links.
        regular_reads_unsupported: Mutex<bool>,
        /// Every `read_regular_file` call's path and cap.
        regular_read_caps: Mutex<Vec<(PathBuf, u64)>>,
    }

    /// In-memory ownership has no asynchronous filesystem cleanup.
    #[async_trait::async_trait]
    impl crate::backend::FileStoreGuard for tokio::sync::OwnedMutexGuard<()> {
        async fn release(self: Box<Self>) -> Result<(), VaultError> {
            drop(self);
            Ok(())
        }
    }

    /// A cleanup failure must not hide the operation's recovery guidance.
    #[tokio::test]
    async fn writer_preserves_operation_error_when_marker_release_fails() {
        let host = make_test_host();
        let directory = PathBuf::from("/store");
        host.deny_delete
            .lock()
            .unwrap()
            .insert(directory.join(".vkm"));
        let backend = FileBackend::new(host);
        let result: Result<(), VaultError> = backend
            .with_file_writer(&directory, async {
                Err(VaultError::Other("Originals are in the backup".into()))
            })
            .await;
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Originals are in the backup")
        );
    }

    /// A transient setup collision is retried by an ordinary writer.
    #[tokio::test]
    async fn writer_retries_a_concurrent_store_directory_creation() {
        let host = make_test_host();
        *host.store_setup_collisions.lock().unwrap() = 1;
        let backend = FileBackend::new(host);
        let result = backend
            .with_file_writer(Path::new("/store"), async { Ok(42) })
            .await;
        assert_eq!(result.unwrap(), 42);
    }

    /// A guarded marker that cannot be reclaimed needs manual recovery guidance.
    #[test]
    fn store_marker_timeout_names_safe_cleanup() {
        let path = Path::new("/store/.vkm");
        let error = crate::marker_lock::lock_timeout(path, &crate::marker_lock::LockWait::start(0));
        assert!(
            error
                .to_string()
                .contains("If no vaultkeeper process is using the store")
        );
        assert!(error.to_string().contains("/store/.vkm"));
    }

    /// Publication stages are `.<hex>.t` siblings of their target, or the
    /// compact undotted hex form.
    fn is_stage(path: &Path) -> bool {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                (name.starts_with('.') && name.ends_with(".t"))
                    || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_hexdigit()))
            })
    }

    impl TestHost {
        /// The error a real host reports for a name the platform cannot hold.
        fn refuse_overlong(&self, path: &Path, permission: &str) -> Result<(), VaultError> {
            let limit = *self.max_name_len.lock().unwrap();
            match (limit, path.file_name()) {
                (Some(limit), Some(name)) if name.len() > limit => Err(VaultError::Filesystem {
                    message: format!("File name too long: {}", path.display()),
                    path: path.display().to_string(),
                    permission: permission.to_string(),
                    code: Some("ENAMETOOLONG".to_string()),
                }),
                _ => Ok(()),
            }
        }
    }

    #[async_trait::async_trait]
    impl HostPlatform for TestHost {
        fn key_unlock(&self) -> crate::backend::KeyUnlock {
            self.unlock.lock().unwrap().clone()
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
            if path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.ends_with(SECRET_SUFFIX) || name.ends_with(SECRET_ONLY_SUFFIX)
            }) {
                *self.entry_read_count.lock().unwrap() += 1;
            }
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
            if is_stage(path) && *self.deny_stage_reads.lock().unwrap() {
                return Err(VaultError::Filesystem {
                    message: format!("Permission denied reading {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: None,
                });
            }
            let found = self.files.lock().unwrap().get(path).cloned();
            match found {
                Some(content) => Ok(content),
                // A stage that is gone reads as the real hosts report it.
                None if is_stage(path) => Err(VaultError::Filesystem {
                    message: format!("Not found: {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: Some("ENOENT".to_string()),
                }),
                None => Err(VaultError::Other(format!("Not found: {}", path.display()))),
            }
        }
        /// As the real hosts do, a link (dangling or not) is refused rather
        /// than followed, and a file over `max_len` is refused; anything else
        /// reads as `read_file` does.
        async fn read_regular_file(
            &self,
            path: &Path,
            max_len: u64,
        ) -> Result<Vec<u8>, VaultError> {
            if self.vanish_on_read.lock().unwrap().remove(path) {
                self.files.lock().unwrap().remove(path);
            }
            self.regular_read_caps
                .lock()
                .unwrap()
                .push((path.to_path_buf(), max_len));
            if *self.regular_reads_unsupported.lock().unwrap() {
                return Err(VaultError::Filesystem {
                    message: format!("Cannot read {} without following links", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: Some("ENOTSUP".to_string()),
                });
            }
            if self.dangling.lock().unwrap().contains(path)
                || self.aliases.lock().unwrap().contains_key(path)
            {
                if path.file_name().is_some_and(|name| {
                    let name = name.to_string_lossy();
                    name.ends_with(SECRET_SUFFIX) || name.ends_with(SECRET_ONLY_SUFFIX)
                }) {
                    *self.entry_read_count.lock().unwrap() += 1;
                }
                return Err(VaultError::Filesystem {
                    message: format!("Not a regular file: {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: Some("ELOOP".to_string()),
                });
            }
            if max_len == 0 {
                // Metadata is available without reading the record, even when
                // the test denies data access to that ciphertext.
                let len = self.files.lock().unwrap().get(path).map(Vec::len);
                return match len {
                    Some(0) => Ok(Vec::new()),
                    Some(_) => Err(VaultError::Filesystem {
                        message: format!("Too large: {}", path.display()),
                        path: path.display().to_string(),
                        permission: "read".into(),
                        code: Some("EFBIG".into()),
                    }),
                    None => Err(VaultError::Filesystem {
                        message: format!("Not found: {}", path.display()),
                        path: path.display().to_string(),
                        permission: "read".into(),
                        code: Some("ENOENT".into()),
                    }),
                };
            }
            let bytes = self.read_file(path).await?;
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_len {
                return Err(VaultError::Filesystem {
                    message: format!("Too large: {}", path.display()),
                    path: path.display().to_string(),
                    permission: "read".to_string(),
                    code: Some("EFBIG".to_string()),
                });
            }
            let pause = self.after_regular_read.lock().unwrap().remove(path);
            if let Some(pause) = pause {
                pause.reached.notify_one();
                pause.resume.notified().await;
            }
            Ok(bytes)
        }
        async fn write_file(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<(), VaultError> {
            self.refuse_overlong(path, "write")?;
            if is_stage(path) && *self.fail_stage_write.lock().unwrap() {
                self.files
                    .lock()
                    .unwrap()
                    .insert(path.to_path_buf(), content[..content.len() / 2].to_vec());
                return Err(VaultError::Filesystem {
                    message: format!("No space left writing {}", path.display()),
                    path: path.display().to_string(),
                    permission: "write".to_string(),
                    code: Some("ENOSPC".to_string()),
                });
            }
            let mut clobber = self.clobber_stage_writes.lock().unwrap();
            let content = if is_stage(path) && *clobber > 0 {
                *clobber -= 1;
                b"other writer".to_vec()
            } else {
                content.to_vec()
            };
            let mut vanish = self.vanish_stage_writes.lock().unwrap();
            if is_stage(path) && *vanish > 0 {
                *vanish -= 1;
                return Ok(());
            }
            self.files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), content);
            Ok(())
        }
        async fn write_file_if_absent(
            &self,
            path: &Path,
            content: &[u8],
            _mode: u32,
        ) -> Result<bool, VaultError> {
            use std::collections::hash_map::Entry;

            if *self.exclusive_unsupported.lock().unwrap() {
                return Err(VaultError::LockingNotSupported {
                    message: format!("No exclusive creation for {}", path.display()),
                });
            }
            if is_stage(path) {
                self.stage_attempts
                    .lock()
                    .unwrap()
                    .push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
            self.refuse_overlong(path, "write")?;
            if is_stage(path) {
                let mut collisions = self.stage_collisions.lock().unwrap();
                if *collisions > 0 {
                    *collisions -= 1;
                    self.files
                        .lock()
                        .unwrap()
                        .insert(path.to_path_buf(), b"other writer".to_vec());
                    return Ok(false);
                }
            }
            let mut files = self.files.lock().unwrap();
            if let Entry::Vacant(entry) = files.entry(path.to_path_buf()) {
                entry.insert(content.to_vec());
                Ok(true)
            } else {
                Ok(false)
            }
        }
        async fn file_exists(&self, path: &Path) -> Result<bool, VaultError> {
            self.refuse_overlong(path, "read")?;
            let interleaved = self.before_exists.lock().unwrap().remove(path);
            if let Some(interleaved) = interleaved {
                interleaved(self);
            }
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
            if let Some((insertion_path, insertion)) =
                self.insertion_after_exists.lock().unwrap().remove(path)
            {
                self.files.lock().unwrap().insert(insertion_path, insertion);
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
            if let Some(replacement) = self.replacement_after_delete.lock().unwrap().remove(path) {
                self.files
                    .lock()
                    .unwrap()
                    .insert(path.to_path_buf(), replacement);
            }
            if let Some((insertion_path, insertion)) =
                self.insertion_after_delete.lock().unwrap().remove(path)
            {
                self.files.lock().unwrap().insert(insertion_path, insertion);
            }
            Ok(())
        }
        fn supports_atomic_rename(&self) -> bool {
            true
        }
        async fn lock_file_store(
            &self,
            directory: &Path,
            wait: bool,
        ) -> Result<Option<Box<dyn crate::backend::FileStoreGuard>>, VaultError> {
            {
                let mut collisions = self.store_setup_collisions.lock().unwrap();
                if *collisions > 0 {
                    *collisions -= 1;
                    return Err(VaultError::Filesystem {
                        message: "Directory already created".into(),
                        path: directory.display().to_string(),
                        permission: "write".into(),
                        code: Some("EEXIST".into()),
                    });
                }
            }
            let lock = self
                .store_locks
                .lock()
                .unwrap()
                .entry(directory.to_owned())
                .or_default()
                .clone();
            let guard = if wait {
                lock.lock_owned().await
            } else {
                lock.try_lock_owned().map_err(|_| VaultError::Filesystem {
                    message: "Lock contention".into(),
                    path: directory.display().to_string(),
                    permission: "lock".into(),
                    code: Some("EEXIST".into()),
                })?
            };
            Ok(Some(Box::new(guard)))
        }
        async fn try_create_lock_file(
            &self,
            path: &Path,
            content: &[u8],
        ) -> Result<(), VaultError> {
            use std::collections::hash_map::Entry;
            match self.files.lock().unwrap().entry(path.to_path_buf()) {
                Entry::Vacant(entry) => {
                    entry.insert(content.to_vec());
                    Ok(())
                }
                Entry::Occupied(_) => Err(VaultError::Filesystem {
                    message: "Lock contention".into(),
                    path: path.display().to_string(),
                    permission: "lock".into(),
                    code: Some("EEXIST".into()),
                }),
            }
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            *self.rename_count.lock().unwrap() += 1;
            let pause = self.before_rename.lock().unwrap().remove(to);
            if let Some(pause) = pause {
                pause.reached.notify_one();
                pause.resume.notified().await;
            }
            if self.fail_rename.lock().unwrap().remove(to) {
                return Err(VaultError::Other("Injected rename failure".into()));
            }
            let mut files = self.files.lock().unwrap();
            let data = files
                .remove(from)
                .ok_or_else(|| VaultError::Other(format!("Not found: {}", from.display())))?;
            files.insert(to.to_path_buf(), data);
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
        fn legacy_file_store_dir(&self) -> Option<&Path> {
            self.legacy_file_store_dir.as_deref()
        }
    }

    fn make_test_host() -> Arc<TestHost> {
        make_host_on(Platform::Linux, "/test/config")
    }

    fn make_host_on(platform: Platform, config_dir: &str) -> Arc<TestHost> {
        Arc::new(test_host_on(platform, config_dir))
    }

    fn test_host_on(platform: Platform, config_dir: &str) -> TestHost {
        TestHost {
            platform,
            aliases: Mutex::new(HashMap::new()),
            files: Mutex::new(HashMap::new()),
            store_locks: Mutex::new(HashMap::new()),
            store_setup_collisions: Mutex::new(0),
            config_dir: PathBuf::from(config_dir),
            unlock: Mutex::new(crate::backend::KeyUnlock::development_plain_key()),
            legacy_file_store_dir: None,
            supports_canonicalize: Mutex::new(true),
            deny_read: Mutex::new(HashSet::new()),
            vanish_on_read: Mutex::new(HashSet::new()),
            deny_delete: Mutex::new(HashSet::new()),
            deny_exists: Mutex::new(HashSet::new()),
            deny_list: Mutex::new(HashSet::new()),
            deny_canonicalize: Mutex::new(HashSet::new()),
            dangling: Mutex::new(HashSet::new()),
            entry_read_count: Mutex::new(0),
            rename_count: Mutex::new(0),
            replacement_after_delete: Mutex::new(HashMap::new()),
            insertion_after_delete: Mutex::new(HashMap::new()),
            insertion_after_exists: Mutex::new(HashMap::new()),
            before_exists: Mutex::new(HashMap::new()),
            after_regular_read: Mutex::new(HashMap::new()),
            fail_rename: Default::default(),
            before_rename: Mutex::new(HashMap::new()),
            stage_collisions: Mutex::new(0),
            exclusive_unsupported: Mutex::new(false),
            fail_stage_write: Mutex::new(false),
            max_name_len: Mutex::new(None),
            stage_attempts: Mutex::new(Vec::new()),
            clobber_stage_writes: Mutex::new(0),
            vanish_stage_writes: Mutex::new(0),
            deny_stage_reads: Mutex::new(false),
            regular_reads_unsupported: Mutex::new(false),
            regular_read_caps: Mutex::new(Vec::new()),
        }
    }

    /// Build a host whose current and pre-#99 file stores are distinct.
    fn make_test_host_with_legacy_store() -> Arc<TestHost> {
        let mut host = test_host_on(Platform::Linux, "/test/config");
        host.legacy_file_store_dir = Some(PathBuf::from("/test/.vaultkeeper/file"));
        Arc::new(host)
    }
    /// Rewrite a stored entry into the pre-versioning shape.
    async fn downgrade_to_legacy(
        host: &Arc<TestHost>,
        backend: &FileBackend,
        id: &str,
        plain: &str,
    ) {
        let key = host
            .read_file(&backend.storage_dir().join(KEY_FILE))
            .await
            .unwrap();
        let path = backend.entry_path(id).await.unwrap();
        host.files
            .lock()
            .unwrap()
            .insert(path, encrypt_legacy_envelope(&key, plain).into_bytes());
    }

    #[tokio::test]
    async fn swapped_entries_fail_to_open() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        backend.store("beta", &"two".into()).await.unwrap();
        let a = backend.entry_path("alpha").await.unwrap();
        let b = backend.entry_path("beta").await.unwrap();
        {
            let mut files = host.files.lock().unwrap();
            let fa = files.get(&a).unwrap().clone();
            let fb = files.get(&b).unwrap().clone();
            files.insert(a, fb);
            files.insert(b, fa);
        }
        assert!(backend.retrieve("alpha").await.is_err());
        assert!(backend.retrieve("beta").await.is_err());
        assert!(backend.verify_all().await.is_err());
    }

    #[tokio::test]
    async fn legacy_entry_is_refused_with_a_migrate_hint() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let err = backend.retrieve("alpha").await.unwrap_err();
        assert!(err.to_string().contains("vaultkeeper migrate"), "{err}");
    }

    #[tokio::test]
    async fn migration_preview_authenticates_without_mutating_a_mixed_store() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("old", &"old value".into()).await.unwrap();
        backend
            .store("current", &"current value".into())
            .await
            .unwrap();
        downgrade_to_legacy(&host, &backend, "old", "old value").await;
        let before = host.files.lock().unwrap().clone();
        let report = backend.migrate(true, true).await.unwrap();
        assert_eq!((report.migrated, report.already_current), (1, 1));
        assert_eq!(*host.files.lock().unwrap(), before);

        let old = backend.entry_path("old").await.unwrap();
        host.files.lock().unwrap().remove(&old);
        let current = backend.entry_path("current").await.unwrap();
        let key = backend.read_store_key(&current).await.unwrap();
        let swapped = encrypt_gcm(&key, "different-id", b"current value").unwrap();
        host.files
            .lock()
            .unwrap()
            .insert(current, swapped.into_bytes());
        let before = host.files.lock().unwrap().clone();
        assert!(backend.migrate(true, true).await.is_err());
        assert!(backend.migrate(false, true).await.is_err());
        assert_eq!(*host.files.lock().unwrap(), before);
    }

    #[tokio::test]
    async fn migrate_upgrades_legacy_entries_and_marks_the_store() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        backend.store("beta", &"two".into()).await.unwrap();
        backend.store("gamma", &"three".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        downgrade_to_legacy(&host, &backend, "beta", "two").await;
        assert!(backend.verify_all().await.is_err());

        let report = backend.migrate(false, true).await.unwrap();
        assert_eq!(report.migrated, 2);
        assert_eq!(report.already_current, 1);
        assert_eq!(backend.retrieve("alpha").await.unwrap().as_bytes(), b"one");
        assert_eq!(backend.retrieve("beta").await.unwrap().as_bytes(), b"two");
        assert_eq!(
            backend.retrieve("gamma").await.unwrap().as_bytes(),
            b"three"
        );
        assert_eq!(backend.verify_all().await.unwrap(), 3);
        // The old copies do not outlive a verified migration.
        let backup = backend.storage_dir().join(".backup-v1");
        assert!(
            !host
                .files
                .lock()
                .unwrap()
                .keys()
                .any(|p| p.starts_with(&backup))
        );

        let again = backend.migrate(false, true).await.unwrap();
        assert_eq!(again.migrated, 0);
        assert_eq!(again.already_current, 3);
    }

    #[tokio::test]
    async fn migrate_refuses_older_entries_once_the_store_is_marked() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        backend.migrate(false, true).await.unwrap();
        // An older envelope turning up afterwards is not rebound to its name.
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let err = backend.migrate(false, true).await.unwrap_err();
        assert!(err.to_string().contains("already migrated"), "{err}");
        assert!(backend.retrieve("alpha").await.is_err());
    }

    #[tokio::test]
    async fn migrate_marks_a_store_that_has_no_secrets() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        backend.delete("alpha").await.unwrap();
        let marker = backend.storage_dir().join(".format");
        backend.migrate(true, true).await.unwrap();
        assert!(!host.files.lock().unwrap().contains_key(&marker));
        backend.migrate(false, true).await.unwrap();
        assert!(host.files.lock().unwrap().contains_key(&marker));
    }

    #[tokio::test]
    async fn migrate_leaves_originals_when_an_entry_does_not_authenticate() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let path = backend.entry_path("alpha").await.unwrap();
        let before = host.files.lock().unwrap().get(&path).unwrap().clone();
        backend.store("beta", &"two".into()).await.unwrap();
        let beta = backend.entry_path("beta").await.unwrap();
        let key = host
            .read_file(&backend.storage_dir().join(KEY_FILE))
            .await
            .unwrap();
        let other = encrypt_gcm(&key, "other", b"two").unwrap();
        host.files.lock().unwrap().insert(beta, other.into_bytes());

        assert!(backend.migrate(false, true).await.is_err());
        assert_eq!(host.files.lock().unwrap().get(&path).unwrap(), &before);
    }

    #[tokio::test]
    async fn a_failed_marker_publish_restores_entries_and_keeps_the_backup() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let path = backend.entry_path("alpha").await.unwrap();
        let bytes = host.files.lock().unwrap().get(&path).unwrap().clone();
        let marker = backend.storage_dir().join(".format");
        let pause = Arc::new(OperationPause::new());
        host.before_rename
            .lock()
            .unwrap()
            .insert(marker.clone(), pause.clone());
        let (result, ()) = tokio::join!(backend.migrate(false, true), async {
            pause.reached.notified().await;
            assert!(host.files.lock().unwrap()[&path].starts_with(b"v2:"));
            let concurrent = tokio::time::timeout(std::time::Duration::from_millis(30), async {
                let value = "value".into();
                tokio::join!(backend.store("other", &value), backend.delete("alpha"))
            });
            assert!(concurrent.await.is_err());
            assert!(host.files.lock().unwrap()[&path].starts_with(b"v2:"));
            assert!(
                backend
                    .migrate(false, true)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("busy")
            );
            assert!(
                backend
                    .migrate(true, true)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("busy")
            );
            host.fail_rename.lock().unwrap().insert(marker.clone());
            pause.resume.notify_one();
        });
        assert!(result.is_err());
        assert_eq!(host.files.lock().unwrap()[&path], bytes);
        let backup = backend
            .storage_dir()
            .join(".backup-v1")
            .join(path.file_name().unwrap());
        assert_eq!(host.files.lock().unwrap()[&backup], bytes);
        assert!(!host.files.lock().unwrap().contains_key(&marker));
        assert_eq!(backend.migrate(false, true).await.unwrap().migrated, 1);
    }

    #[tokio::test]
    async fn migration_refuses_a_listed_entry_that_disappears_before_read() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let path = backend.entry_path("alpha").await.unwrap();
        host.vanish_on_read.lock().unwrap().insert(path.clone());
        assert!(backend.migrate(false, true).await.is_err());
        assert!(
            !host
                .files
                .lock()
                .unwrap()
                .contains_key(&backend.storage_dir().join(".format"))
        );
    }

    #[tokio::test]
    async fn migration_refuses_an_unreadable_or_unrecognized_entry() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        let path = backend.entry_path("alpha").await.unwrap();
        host.deny_read.lock().unwrap().insert(path.clone());
        assert!(backend.migrate(false, true).await.is_err());
        host.deny_read.lock().unwrap().clear();
        host.files.lock().unwrap().insert(
            backend.storage_dir().join("invalid.enc"),
            b"damaged".to_vec(),
        );
        assert!(backend.migrate(false, true).await.is_err());
        assert!(
            !host
                .files
                .lock()
                .unwrap()
                .contains_key(&backend.storage_dir().join(".format"))
        );
    }

    #[tokio::test]
    async fn failed_migration_preserves_an_external_replacement() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let path = backend.entry_path("alpha").await.unwrap();
        let marker = backend.storage_dir().join(".format");
        let pause = Arc::new(OperationPause::new());
        host.before_rename
            .lock()
            .unwrap()
            .insert(marker.clone(), pause.clone());
        let replacement = b"external writer".to_vec();
        let (result, ()) = tokio::join!(backend.migrate(false, true), async {
            pause.reached.notified().await;
            host.files
                .lock()
                .unwrap()
                .insert(path.clone(), replacement.clone());
            host.fail_rename.lock().unwrap().insert(marker);
            pause.resume.notify_one();
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Could not restore")
        );
        assert_eq!(host.files.lock().unwrap()[&path], replacement);
        assert!(
            host.files.lock().unwrap().contains_key(
                &backend
                    .storage_dir()
                    .join(".backup-v1")
                    .join(path.file_name().unwrap())
            )
        );
    }

    #[tokio::test]
    async fn migration_recovers_a_missing_record_before_clearing_its_backup() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let layout = backend.storage_layout().await.unwrap();
        let path = layout.entry_path("alpha", SECRET_SUFFIX);
        let backup = layout
            .directory
            .join(".backup-v1")
            .join(path.file_name().unwrap());
        let bytes = host.files.lock().unwrap().remove(&path).unwrap();
        host.files
            .lock()
            .unwrap()
            .insert(backup.clone(), bytes.clone());

        assert!(
            backend
                .migrate(false, false)
                .await
                .unwrap_err()
                .to_string()
                .contains("older writers")
        );
        assert_eq!(host.files.lock().unwrap()[&backup], bytes);
        assert_eq!(backend.migrate(false, true).await.unwrap().migrated, 1);
        assert_eq!(backend.retrieve("alpha").await.unwrap(), "one".into());
        assert!(!host.files.lock().unwrap().contains_key(&backup));
        backend.delete("alpha").await.unwrap();
        assert!(backend.retrieve("alpha").await.is_err());
    }

    #[tokio::test]
    async fn backup_cleanup_failure_is_reported_and_a_marked_rerun_cleans_it() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let layout = backend.storage_layout().await.unwrap();
        let path = layout.entry_path("alpha", SECRET_SUFFIX);
        let backup = layout
            .directory
            .join(".backup-v1")
            .join(path.file_name().unwrap());
        host.deny_delete.lock().unwrap().insert(backup.clone());

        assert!(
            backend
                .migrate(false, true)
                .await
                .unwrap_err()
                .to_string()
                .contains("backup")
        );
        assert!(host.files.lock().unwrap().contains_key(&backup));
        assert_eq!(backend.retrieve("alpha").await.unwrap(), "one".into());
        host.deny_delete.lock().unwrap().remove(&backup);
        assert_eq!(
            backend.migrate(false, true).await.unwrap().already_current,
            1
        );
        assert!(!host.files.lock().unwrap().contains_key(&backup));
    }

    #[tokio::test]
    async fn delete_retries_cleanup_when_only_the_backup_survives() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &backend, "alpha", "one").await;
        let path = backend.entry_path("alpha").await.unwrap();
        let backup = backend
            .storage_dir()
            .join(".backup-v1")
            .join(path.file_name().unwrap());
        let original = host.read_file(&path).await.unwrap();
        host.write_file(&backup, &original, 0o600).await.unwrap();
        host.deny_delete.lock().unwrap().insert(backup.clone());

        assert!(
            backend
                .delete("alpha")
                .await
                .unwrap_err()
                .to_string()
                .contains("migration backup")
        );
        assert!(!host.file_exists(&path).await.unwrap());
        assert!(host.file_exists(&backup).await.unwrap());

        host.deny_delete.lock().unwrap().remove(&backup);
        backend.delete("alpha").await.unwrap();
        assert!(!host.file_exists(&backup).await.unwrap());
    }

    /// Seed an identity at the legacy `.enc` name without making enrollment
    /// write there. This keeps compatibility tests explicit about exercising
    /// an identity created by an earlier release.
    async fn seed_legacy_signing_identity(
        backend: &FileBackend,
        host: &TestHost,
        id: &str,
    ) -> SigningPublicKey {
        backend
            .generate_signing_key(id, SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let public = backend.get_public_key(id).await.unwrap();
        let stem = hex_encode(id.as_bytes());
        let current = host.config_dir.join("signing").join(format!("{stem}.sig"));
        let legacy = host.config_dir.join("signing").join(format!("{stem}.enc"));
        let envelope = host.read_file(&current).await.unwrap();
        host.delete_file(&current).await.unwrap();
        host.write_file(&legacy, &envelope, 0o600).await.unwrap();
        public
    }

    #[tokio::test]
    async fn overlapping_first_writes_both_succeed_without_retry() {
        let host = make_test_host();
        let first = FileBackend::new(host.clone());
        let second = FileBackend::new(host.clone());
        let path = first
            .storage_layout()
            .await
            .unwrap()
            .entry_path("first", SECRET_SUFFIX);
        let pause = Arc::new(OperationPause::new());
        host.before_rename
            .lock()
            .unwrap()
            .insert(path, pause.clone());
        let (one, two) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let one = SecretValue::from("one");
            let two = SecretValue::from("two");
            tokio::join!(first.store("first", &one), async {
                pause.reached.notified().await;
                let write = second.store("second", &two);
                tokio::pin!(write);
                tokio::select! {
                    result = &mut write => {
                        pause.resume.notify_one();
                        return result;
                    }
                    () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
                }
                pause.resume.notify_one();
                write.await
            })
        })
        .await
        .unwrap();
        one.unwrap();
        two.unwrap();

        let reopened = FileBackend::new(host.clone());
        assert_eq!(reopened.retrieve("first").await.unwrap().as_bytes(), b"one");
        assert_eq!(
            reopened.retrieve("second").await.unwrap().as_bytes(),
            b"two"
        );
    }

    #[tokio::test]
    async fn fallback_delete_waits_for_a_migration_configured_for_that_directory() {
        let host = make_test_host_with_legacy_store();
        let directory = host.legacy_file_store_dir().unwrap();
        let direct = FileBackend {
            host: host.clone(),
            storage_dir: Some(directory.to_owned()),
        };
        direct.store("alpha", &"one".into()).await.unwrap();
        downgrade_to_legacy(&host, &direct, "alpha", "one").await;
        let path = direct.entry_path("alpha").await.unwrap();
        let pause = Arc::new(OperationPause::new());
        host.before_rename
            .lock()
            .unwrap()
            .insert(directory.join(".format"), pause.clone());
        let fallback = FileBackend::new(host.clone());

        let (migrated, deleted) = tokio::join!(direct.migrate(false, true), async {
            pause.reached.notified().await;
            let delete = fallback.delete("alpha");
            tokio::pin!(delete);
            tokio::select! {
                result = &mut delete => {
                    pause.resume.notify_one();
                    panic!("Deletion escaped the migration lock: {result:?}");
                }
                () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            assert!(host.file_exists(&path).await.unwrap());
            pause.resume.notify_one();
            delete.await
        });
        assert_eq!(migrated.unwrap().migrated, 1);
        deleted.unwrap();
        assert!(!host.file_exists(&path).await.unwrap());
    }

    #[tokio::test]
    async fn delete_retires_its_recovery_copy_without_discarding_other_originals() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("alpha", &"one".into()).await.unwrap();
        let directory = backend.storage_dir().join(".backup-v1");
        let backup = directory.join(format!("{}.enc", hex_encode(b"alpha")));
        let unrelated = directory.join(format!("{}.enc", hex_encode(b"beta")));
        host.write_file(&backup, b"old alpha", 0o600).await.unwrap();
        host.write_file(&unrelated, b"old beta", 0o600)
            .await
            .unwrap();
        let stage = directory.join(".vXY");
        host.write_file(&stage, b"old alpha", 0o600).await.unwrap();

        backend.delete("alpha").await.unwrap();
        assert!(!host.file_exists(&backup).await.unwrap());
        assert!(host.file_exists(&unrelated).await.unwrap());
        assert!(!host.file_exists(&stage).await.unwrap());
        assert!(backend.retrieve("alpha").await.is_err());
    }

    #[tokio::test]
    async fn reading_existing_record_does_not_replace_missing_master_key() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("record", &"secret".into()).await.unwrap();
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

        backend.store("record", &"secret".into()).await.unwrap();

        let reopened = FileBackend::new(host);
        assert_eq!(
            reopened.retrieve("record").await.unwrap().as_bytes(),
            b"secret"
        );
    }

    /// Existing records are sealed under the current master key. A write must
    /// not replace a malformed key underneath them, which would make every
    /// one of them permanently undecryptable.
    #[tokio::test]
    async fn writing_refuses_to_replace_a_malformed_master_key_under_existing_records() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("record", &"secret".into()).await.unwrap();
        let key_path = backend.storage_dir().join(KEY_FILE);
        let malformed = vec![7; GCM_KEY_BYTES - 1];
        host.files
            .lock()
            .unwrap()
            .insert(key_path.clone(), malformed.clone());

        let err = backend.store("another", &"value".into()).await.unwrap_err();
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
        let sealed = encrypt_gcm(&lost, "test-id", b"sealed")
            .unwrap()
            .into_bytes();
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

            let err = backend.store("another", &"value".into()).await.unwrap_err();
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
        backend.store("first", &"value".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("first").await.unwrap().as_bytes(),
            b"value"
        );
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

        let err = backend.store("record", &"secret".into()).await.unwrap_err();
        assert!(
            matches!(&err, VaultError::Decryption { message, .. }
                if message.contains("could not be listed")),
            "{err:?}"
        );
        assert_eq!(host.read_file(&key_path).await.unwrap(), malformed);
    }

    /// A public constructor must preserve the same nonblank configured-path
    /// invariant as config loading, because library callers can construct
    /// backend entries directly without passing through the parser.
    #[test]
    fn from_backend_configs_rejects_blank_file_storage_paths() {
        for invalid_path in ["", " \t "] {
            let host = make_test_host();
            let mut config = default_backend_entries();
            config[0].path = Some(invalid_path.to_string());

            match FileBackend::from_backend_configs(host, &config[..]) {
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
        backend.store("my-key", &"my-secret".into()).await.unwrap();

        assert!(backend.exists("my-key").await.unwrap());
        assert!(!backend.exists("other-key").await.unwrap());

        let retrieved = backend.retrieve("my-key").await.unwrap();
        assert_eq!(retrieved.as_bytes(), b"my-secret");
    }

    #[tokio::test]
    async fn file_backend_reopens_binary_secret_without_changing_bytes() {
        let host = make_test_host();
        let bytes = b"\0\xff\r\n";
        let backend = FileBackend::new(host.clone());
        backend
            .store("binary", &SecretValue::from(bytes.to_vec()))
            .await
            .unwrap();

        let reopened = FileBackend::new(host);
        assert_eq!(reopened.retrieve("binary").await.unwrap().as_bytes(), bytes);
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
        backend
            .store("locked-secret", &"value".into())
            .await
            .unwrap();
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
        backend.store("unreadable", &"value".into()).await.unwrap();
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
        backend.store("unreadable", &"value".into()).await.unwrap();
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
        backend.store("unreadable", &"value".into()).await.unwrap();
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
        backend.store("unreadable", &"old".into()).await.unwrap();
        let entry = backend.storage_dir().join("756e7265616461626c65.enc");
        host.deny_read.lock().unwrap().insert(entry.clone());

        backend.store("unreadable", &"new".into()).await.unwrap();
        host.deny_read.lock().unwrap().remove(&entry);
        assert_eq!(
            backend.retrieve("unreadable").await.unwrap().as_bytes(),
            b"new"
        );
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
        backend.store("probe-fails", &"value".into()).await.unwrap();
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
        backend
            .store("locked-delete", &"value".into())
            .await
            .unwrap();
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
        backend.store("corrupt-me", &"value".into()).await.unwrap();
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
        backend.store("garbled", &"value".into()).await.unwrap();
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
        backend.store("delete-me", &"temp".into()).await.unwrap();
        assert!(backend.exists("delete-me").await.unwrap());
        backend.delete("delete-me").await.unwrap();
        assert!(!backend.exists("delete-me").await.unwrap());
    }

    /// Path of `id` under the legacy store with `suffix`.
    fn legacy_path(host: &TestHost, id: &str, suffix: &str) -> PathBuf {
        host.legacy_file_store_dir
            .as_ref()
            .unwrap()
            .join(format!("{}{suffix}", hex_encode(id.as_bytes())))
    }

    /// Ciphertext for `secret` under the store's existing key, as a
    /// concurrent client would publish it. Creates the key with a warm-up
    /// write when the store has none yet.
    async fn concurrent_ciphertext(
        host: &TestHost,
        backend: &FileBackend,
        secret: &str,
    ) -> Vec<u8> {
        let key_path = backend.storage_dir().join(KEY_FILE);
        if !host.files.lock().unwrap().contains_key(&key_path) {
            backend.store("warm-up", &"warm-up".into()).await.unwrap();
            backend.delete("warm-up").await.unwrap();
        }
        let key = host.files.lock().unwrap().get(&key_path).unwrap().clone();
        encrypt_gcm(&key, "rotated", secret.as_bytes())
            .unwrap()
            .into_bytes()
    }

    /// Deletion must cover every lookup location shared with the TypeScript
    /// SDK, under both secret filenames, so reopening through that SDK cannot
    /// reveal a retired value.
    #[tokio::test]
    async fn file_backend_delete_removes_current_and_legacy_copies() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", &"current".into()).await.unwrap();
        let current_entry = backend.entry_path("rotated").await.unwrap();
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        let legacy_secret_only = legacy_path(&host, "rotated", SECRET_ONLY_SUFFIX);
        let unrelated_entry = legacy_path(&host, "unrelated", SECRET_SUFFIX);
        for path in [&legacy_entry, &legacy_secret_only, &unrelated_entry] {
            host.files
                .lock()
                .unwrap()
                .insert(path.clone(), b"retired".to_vec());
        }

        backend.delete("rotated").await.unwrap();

        {
            let files = host.files.lock().unwrap();
            assert!(!files.contains_key(&current_entry));
            assert!(!files.contains_key(&legacy_entry));
            assert!(!files.contains_key(&legacy_secret_only));
            assert!(files.contains_key(&unrelated_entry));
        }
        assert!(!backend.exists("rotated").await.unwrap());
        assert!(matches!(
            backend.retrieve("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
        assert!(
            !backend
                .list()
                .await
                .unwrap()
                .contains(&"rotated".to_string())
        );
    }

    /// A current entry under the secret-only `.sec` name is retired the same
    /// way: legacy copies first, then the current entry.
    #[tokio::test]
    async fn file_backend_delete_retires_legacy_copy_of_secret_only_entry() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", &"current".into()).await.unwrap();
        let established = backend.entry_path("rotated").await.unwrap();
        let secret_only = established.with_extension("sec");
        {
            let mut files = host.files.lock().unwrap();
            let ciphertext = files.remove(&established).unwrap();
            files.insert(secret_only.clone(), ciphertext);
        }
        assert_eq!(backend.entry_path("rotated").await.unwrap(), secret_only);
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());

        backend.delete("rotated").await.unwrap();

        let files = host.files.lock().unwrap();
        assert!(!files.contains_key(&secret_only));
        assert!(!files.contains_key(&legacy_entry));
        // The current entry was removed after the legacy copy, so no marker
        // was needed to keep the retired value hidden.
        assert!(!files.contains_key(&backend.deletion_path("rotated")));
    }

    /// A failed legacy unlink must not leave the requested id retrievable.
    /// Deletion publishes the suppression marker, removes the current entry,
    /// and then surfaces the legacy failure so the caller learns a retired
    /// copy may remain on disk.
    #[tokio::test]
    async fn file_backend_delete_suppresses_legacy_when_legacy_unlink_fails() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", &"current".into()).await.unwrap();
        let current_entry = backend.entry_path("rotated").await.unwrap();
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        host.deny_delete
            .lock()
            .unwrap()
            .insert(legacy_entry.clone());

        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::Filesystem { .. })
        ));

        {
            let files = host.files.lock().unwrap();
            assert!(!files.contains_key(&current_entry));
            assert_eq!(
                files
                    .get(&backend.deletion_path("rotated"))
                    .map(Vec::as_slice),
                Some(DELETED_ENTRY_MARKER)
            );
        }
        assert!(!backend.exists("rotated").await.unwrap());
        assert!(matches!(
            backend.retrieve("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
    }

    /// An unreadable legacy store (EACCES/ENOTDIR on the probe) must not make
    /// the current credential unrevocable. The marker covers any legacy copy,
    /// the current entry is removed, and the probe failure is still reported.
    #[tokio::test]
    async fn file_backend_delete_revokes_current_when_legacy_probe_fails() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", &"current".into()).await.unwrap();
        let current_entry = backend.entry_path("rotated").await.unwrap();
        host.deny_exists
            .lock()
            .unwrap()
            .insert(legacy_path(&host, "rotated", SECRET_SUFFIX));

        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::Filesystem { .. })
        ));

        {
            let files = host.files.lock().unwrap();
            assert!(!files.contains_key(&current_entry));
            assert_eq!(
                files
                    .get(&backend.deletion_path("rotated"))
                    .map(Vec::as_slice),
                Some(DELETED_ENTRY_MARKER)
            );
        }
        assert!(matches!(
            backend.retrieve("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
    }

    /// A deletion marker holds a versioned payload, never ciphertext, so it
    /// is not a record sealed under the store's key: it must not block the
    /// first write from creating that key.
    #[tokio::test]
    async fn file_backend_deletion_marker_does_not_block_key_creation() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        host.files.lock().unwrap().insert(
            legacy_path(&host, "retired", SECRET_SUFFIX),
            b"old".to_vec(),
        );
        backend.delete("retired").await.unwrap();
        let marker = backend.deletion_path("retired");
        let key_path = backend.storage_dir().join(KEY_FILE);
        {
            let files = host.files.lock().unwrap();
            assert!(files.contains_key(&marker));
            assert!(!files.contains_key(&key_path));
        }

        backend.store("fresh", &"value".into()).await.unwrap();

        assert!(host.files.lock().unwrap().contains_key(&key_path));
        assert!(host.files.lock().unwrap().contains_key(&marker));
        assert_eq!(
            backend.retrieve("fresh").await.unwrap().as_bytes(),
            b"value"
        );
        assert_eq!(backend.list().await.unwrap(), ["fresh"]);
    }

    /// A configured storage path is isolated: it never consults, deletes, or
    /// suppresses the legacy store.
    #[tokio::test]
    async fn configured_store_delete_never_touches_legacy_store() {
        let host = make_test_host_with_legacy_store();
        let mut config = default_backend_entries();
        config[0].path = Some(host.config_dir.join("isolated").display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());

        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));

        let files = host.files.lock().unwrap();
        assert!(files.contains_key(&legacy_entry));
        assert!(!files.contains_key(&backend.deletion_path("rotated")));
    }

    /// A current entry that is a link elsewhere is refused, as every file
    /// store operation refuses it, and the link itself is never touched. The
    /// legacy copy is suppressed and retired first, so removing the link, as
    /// the error asks, cannot expose the retired value to legacy readers.
    #[tokio::test]
    async fn file_backend_delete_refuses_linked_current_entry_after_suppressing_legacy() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend
            .storage_dir()
            .join(format!("{}.enc", hex_encode(b"rotated")));
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(current_entry.clone(), b"link".to_vec());
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        host.aliases
            .lock()
            .unwrap()
            .insert(current_entry.clone(), legacy_entry.clone());

        let error = backend.delete("rotated").await.unwrap_err();
        assert!(matches!(
            &error,
            VaultError::Filesystem { code: Some(code), message, path, .. }
                if code == "ELOOP"
                    && message.contains("Remove the link, then run delete again")
                    && *path == current_entry.display().to_string()
        ));

        {
            let files = host.files.lock().unwrap();
            assert_eq!(
                files.get(&current_entry).map(Vec::as_slice),
                Some(&b"link"[..])
            );
            assert!(!files.contains_key(&legacy_entry));
            assert_eq!(
                files
                    .get(&backend.deletion_path("rotated"))
                    .map(Vec::as_slice),
                Some(DELETED_ENTRY_MARKER)
            );
        }

        // After the user removes the link, a retry finds nothing left.
        host.files.lock().unwrap().remove(&current_entry);
        host.aliases.lock().unwrap().remove(&current_entry);
        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
    }

    /// The link refusal still publishes the marker when the legacy copy
    /// cannot be unlinked; the retry reports the legacy failure.
    #[tokio::test]
    async fn file_backend_linked_current_entry_suppresses_undeletable_legacy_copy() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend
            .storage_dir()
            .join(format!("{}.sec", hex_encode(b"rotated")));
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        host.dangling.lock().unwrap().insert(current_entry.clone());
        host.aliases
            .lock()
            .unwrap()
            .insert(current_entry.clone(), PathBuf::from("/elsewhere"));
        host.deny_delete
            .lock()
            .unwrap()
            .insert(legacy_entry.clone());

        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::Filesystem { code: Some(ref code), ref message, .. })
                if code == "ELOOP" && message.contains("Remove the link")
        ));
        let files = host.files.lock().unwrap();
        assert!(files.contains_key(&legacy_entry));
        assert!(files.contains_key(&backend.deletion_path("rotated")));
        assert!(host.dangling.lock().unwrap().contains(&current_entry));
    }

    /// Issue #470: two deletes classify the same linked current entry. One
    /// finishes, the user removes the link and stores a replacement, and only
    /// then does the other resume. The stale delete must neither move nor
    /// unlink the replacement: a linked entry is refused, never relocated.
    #[tokio::test]
    async fn file_backend_stale_linked_entry_delete_preserves_later_replacement() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend
            .storage_dir()
            .join(format!("{}.sec", hex_encode(b"rotated")));
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        let marker = backend.deletion_path("rotated");
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        host.dangling.lock().unwrap().insert(current_entry.clone());
        host.aliases
            .lock()
            .unwrap()
            .insert(current_entry.clone(), PathBuf::from("/elsewhere"));

        // This delete has already classified the link when it probes the
        // marker. There, the other delete completes (marker published, legacy
        // copy retired), the link is removed and a replacement is stored.
        {
            let (current_entry, legacy_entry, marker) =
                (current_entry.clone(), legacy_entry.clone(), marker.clone());
            host.before_exists.lock().unwrap().insert(
                marker.clone(),
                Box::new(move |host: &TestHost| {
                    let mut files = host.files.lock().unwrap();
                    files.insert(marker, DELETED_ENTRY_MARKER.to_vec());
                    files.remove(&legacy_entry);
                    host.dangling.lock().unwrap().remove(&current_entry);
                    host.aliases.lock().unwrap().remove(&current_entry);
                    files.insert(current_entry, b"replacement".to_vec());
                }),
            );
        }
        let renames = *host.rename_count.lock().unwrap();

        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::Filesystem { code: Some(ref code), ref path, .. })
                if code == "ELOOP" && *path == current_entry.display().to_string()
        ));

        assert!(host.before_exists.lock().unwrap().is_empty());
        // The marker already existed, so nothing was renamed at all.
        assert_eq!(*host.rename_count.lock().unwrap(), renames);
        let files = host.files.lock().unwrap();
        assert_eq!(
            files.get(&current_entry).map(Vec::as_slice),
            Some(&b"replacement"[..])
        );
        assert_eq!(
            files.get(&marker).map(Vec::as_slice),
            Some(DELETED_ENTRY_MARKER)
        );
        assert!(!files.contains_key(&legacy_entry));
    }

    /// Readers test only that the marker name is occupied, so a non-file
    /// entry there (for example a directory a rename cannot replace) already
    /// suppresses the legacy copy and must not block revocation.
    #[tokio::test]
    async fn file_backend_delete_accepts_occupied_non_file_marker() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        let marker = backend.deletion_path("rotated");
        host.dangling.lock().unwrap().insert(marker.clone());
        let renames = *host.rename_count.lock().unwrap();

        backend.delete("rotated").await.unwrap();

        assert_eq!(*host.rename_count.lock().unwrap(), renames);
        let files = host.files.lock().unwrap();
        assert!(!files.contains_key(&legacy_entry));
        assert!(!files.contains_key(&marker));
        assert!(host.dangling.lock().unwrap().contains(&marker));
    }

    /// Legacy names are unlinked without signing-ownership classification:
    /// the legacy store is never a native signing directory, so even an
    /// `.enc` entry that does not authenticate as a secret is retired.
    #[tokio::test]
    async fn file_backend_delete_unlinks_unclassified_legacy_entries() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", &"current".into()).await.unwrap();
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        let legacy_secret_only = legacy_path(&host, "rotated", SECRET_ONLY_SUFFIX);
        // Well-formed envelope shape under no key this host knows.
        let foreign = encrypt_gcm(&[7u8; 32], "test-id", b"not this store's secret").unwrap();
        for path in [&legacy_entry, &legacy_secret_only] {
            host.files
                .lock()
                .unwrap()
                .insert(path.clone(), foreign.as_bytes().to_vec());
        }
        let signing_dir = host.config_dir.join("signing");
        assert_ne!(
            host.legacy_file_store_dir.as_deref(),
            Some(signing_dir.as_path())
        );

        backend.delete("rotated").await.unwrap();

        let files = host.files.lock().unwrap();
        assert!(!files.contains_key(&legacy_entry));
        assert!(!files.contains_key(&legacy_secret_only));
    }

    /// A stage-name collision must never truncate or remove the other
    /// writer's stage; the store retries with a fresh name.
    #[tokio::test]
    async fn file_backend_store_retries_stage_collisions_without_touching_them() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.stage_collisions.lock().unwrap() = 2;

        backend.store("", &"value".into()).await.unwrap();

        assert_eq!(backend.retrieve("").await.unwrap().as_bytes(), b"value");
        let files = host.files.lock().unwrap();
        let stages: Vec<_> = files.keys().filter(|path| is_stage(path)).collect();
        assert_eq!(stages.len(), 2);
        for stage in stages {
            assert_eq!(
                files.get(stage).map(Vec::as_slice),
                Some(&b"other writer"[..])
            );
        }
    }

    /// In a directory that can hold only the shortest entry name (`61.enc`),
    /// the ordinary stage name is too long; publication falls back to a
    /// compact stage name that fits, and still retries its collisions (#468).
    #[tokio::test]
    async fn file_backend_store_falls_back_to_a_compact_stage_name_at_the_path_limit() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.max_name_len.lock().unwrap() = Some("61.enc".len());
        host.stage_attempts.lock().unwrap().clear();
        *host.stage_collisions.lock().unwrap() = 2;

        backend.store("a", &"value".into()).await.unwrap();

        assert_eq!(backend.retrieve("a").await.unwrap().as_bytes(), b"value");
        let attempts = host.stage_attempts.lock().unwrap().clone();
        assert_eq!(attempts.len(), 4, "{attempts:?}");
        assert!(attempts[0].starts_with('.') && attempts[0].ends_with(".t"));
        // Each compact name is as long as `61.enc`: 24 random bits.
        for compact in &attempts[1..] {
            assert_eq!(compact.len(), "61.enc".len(), "{attempts:?}");
            assert!(
                compact.bytes().all(|b| b.is_ascii_hexdigit()),
                "{attempts:?}"
            );
        }
        // Only the two stages another writer held remain.
        let files = host.files.lock().unwrap();
        let stages: Vec<_> = files.keys().filter(|path| is_stage(path)).collect();
        assert_eq!(stages.len(), 2);
        for stage in stages {
            assert_eq!(
                files.get(stage).map(Vec::as_slice),
                Some(&b"other writer"[..])
            );
        }
    }

    /// A host without no-replace creation never gets a compact stage name:
    /// with as few as 24 random bits, two writers could pick the same name and
    /// one could publish the other's ciphertext under its entry. The host's
    /// `ENAMETOOLONG` for the ordinary name is reported instead, and nothing
    /// is staged under a compact name (#468).
    #[tokio::test]
    async fn file_backend_store_refuses_a_compact_stage_without_exclusive_creation() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.max_name_len.lock().unwrap() = Some("61.enc".len());
        *host.exclusive_unsupported.lock().unwrap() = true;
        let writes_before = host.files.lock().unwrap().len();

        let error = backend.store("a", &"value".into()).await.unwrap_err();

        match &error {
            VaultError::Filesystem {
                code: Some(code),
                path,
                ..
            } => {
                assert_eq!(code, "ENAMETOOLONG");
                // The refusal names the ordinary dotted stage.
                let name = Path::new(path).file_name().unwrap().to_string_lossy();
                assert!(name.starts_with('.') && name.ends_with(".t"), "{error:?}");
            }
            other => panic!("expected ENAMETOOLONG, got {other:?}"),
        }
        let files = host.files.lock().unwrap();
        assert_eq!(files.len(), writes_before);
        assert!(!files.keys().any(|path| is_stage(path)));
    }

    /// On a host without no-replace creation, a stage that is gone when this
    /// writer reads it back was taken (overwritten and published) by another
    /// writer that picked the same name. That is a collision, not a failure:
    /// a fresh name is tried and the store succeeds.
    #[tokio::test]
    async fn best_effort_reservation_retries_a_stage_that_vanished_before_its_re_read() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.exclusive_unsupported.lock().unwrap() = true;
        *host.vanish_stage_writes.lock().unwrap() = 2;

        backend.store("a", &"value".into()).await.unwrap();

        assert_eq!(backend.retrieve("a").await.unwrap().as_bytes(), b"value");
        assert_eq!(*host.vanish_stage_writes.lock().unwrap(), 0);
        assert!(!host.files.lock().unwrap().keys().any(|path| is_stage(path)));
    }

    /// On a host without no-replace creation, a stage this writer cannot read
    /// back is neither published nor removed: another writer may own it now.
    #[tokio::test]
    async fn best_effort_reservation_leaves_a_stage_it_cannot_verify() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.exclusive_unsupported.lock().unwrap() = true;
        *host.deny_stage_reads.lock().unwrap() = true;

        let error = backend.store("a", &"value".into()).await.unwrap_err();

        assert!(
            matches!(&error, VaultError::Filesystem { code: None, message, .. }
                if message.starts_with("Permission denied reading")),
            "{error:?}"
        );
        let files = host.files.lock().unwrap();
        assert_eq!(files.keys().filter(|path| is_stage(path)).count(), 1);
    }

    /// A compact stage name takes the destination's own length, so a longer
    /// entry name gets more random bits, up to 128.
    #[test]
    fn compact_stage_names_track_the_destination_name_length() {
        for (destination, expected) in [(5, 5), (6, 6), (13, 13), (32, 32), (254, 32)] {
            let name = compact_stage_name(destination).unwrap();
            assert_eq!(name.len(), expected, "{name}");
            assert!(!name.contains('.'));
            assert!(name.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }

    /// On a host without no-replace creation, a writer that probed the same
    /// stage name can overwrite this writer's stage before it is renamed. A
    /// stage overwritten before this writer re-reads it is left to the other
    /// writer and a fresh name is tried. (An overwrite after the re-read can
    /// still slip through; the re-read narrows that window, it cannot close
    /// it.)
    #[tokio::test]
    async fn best_effort_reservation_never_publishes_a_stage_another_writer_overwrote() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.exclusive_unsupported.lock().unwrap() = true;
        *host.clobber_stage_writes.lock().unwrap() = 2;

        backend.store("a", &"value".into()).await.unwrap();

        assert_eq!(backend.retrieve("a").await.unwrap().as_bytes(), b"value");
        // The two overwritten stages stay with the writer that owns them.
        let files = host.files.lock().unwrap();
        let stages: Vec<_> = files.keys().filter(|path| is_stage(path)).collect();
        assert_eq!(stages.len(), 2, "{stages:?}");
        for stage in stages {
            assert_eq!(
                files.get(stage).map(Vec::as_slice),
                Some(&b"other writer"[..])
            );
        }
    }

    /// When even the compact stage name is too long, the host's error is
    /// reported after one fallback instead of retrying indefinitely.
    #[tokio::test]
    async fn file_backend_store_reports_a_directory_too_deep_for_any_stage() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.max_name_len.lock().unwrap() = Some(3);
        host.stage_attempts.lock().unwrap().clear();

        let error = backend.store("a", &"value".into()).await.unwrap_err();

        assert!(matches!(
            error,
            VaultError::Filesystem { code: Some(ref code), .. } if code == "ENAMETOOLONG"
        ));
        assert_eq!(host.stage_attempts.lock().unwrap().len(), 2);
        assert!(!host.files.lock().unwrap().keys().any(|path| is_stage(path)));
    }

    /// On a host without no-replace creation, a failed stage write must not
    /// leave a partially written stage behind, and the original error wins.
    #[tokio::test]
    async fn file_backend_store_removes_stage_after_write_failure() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("warm-up", &"value".into()).await.unwrap();
        *host.exclusive_unsupported.lock().unwrap() = true;
        *host.fail_stage_write.lock().unwrap() = true;

        let error = backend.store("id", &"value".into()).await.unwrap_err();

        assert!(matches!(
            error,
            VaultError::Filesystem { code: Some(ref code), .. } if code == "ENOSPC"
        ));
        assert!(!host.files.lock().unwrap().keys().any(|path| is_stage(path)));
    }

    /// Deletion must stop before touching legacy data when current-entry
    /// metadata cannot be trusted. This preserves both locations for retry.
    #[tokio::test]
    async fn file_backend_delete_preserves_locations_when_current_metadata_fails() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend.entry_path("rotated").await.unwrap();
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        host.deny_exists
            .lock()
            .unwrap()
            .insert(current_entry.clone());

        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::Filesystem { .. })
        ));

        let files = host.files.lock().unwrap();
        assert!(!files.contains_key(&current_entry));
        assert!(files.contains_key(&legacy_entry));
        assert!(!files.contains_key(&backend.deletion_path("rotated")));
    }

    /// A store that creates a previously absent current entry after deletion's
    /// snapshot is newer and must survive legacy cleanup.
    #[tokio::test]
    async fn file_backend_delete_preserves_store_after_absent_current_snapshot() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend.entry_path("rotated").await.unwrap();
        let legacy_entry = legacy_path(&host, "rotated", SECRET_SUFFIX);
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        let replacement = concurrent_ciphertext(&host, &backend, "replacement").await;
        host.insertion_after_delete
            .lock()
            .unwrap()
            .insert(legacy_entry, (current_entry, replacement));

        backend.delete("rotated").await.unwrap();

        assert!(
            host.files
                .lock()
                .unwrap()
                .contains_key(&backend.deletion_path("rotated"))
        );
        assert_eq!(
            backend.retrieve("rotated").await.unwrap().as_bytes(),
            b"replacement"
        );
    }

    /// A store published before a delete that observes its ciphertext is
    /// ordered first. The delete removes the current entry while the durable
    /// marker continues suppressing the retired fallback location.
    #[tokio::test]
    async fn file_backend_later_delete_removes_published_store() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend.entry_path("rotated").await.unwrap();
        let deletion_entry = backend.deletion_path("rotated");
        host.files.lock().unwrap().insert(
            legacy_path(&host, "rotated", SECRET_SUFFIX),
            b"retired".to_vec(),
        );
        host.files
            .lock()
            .unwrap()
            .insert(deletion_entry.clone(), DELETED_ENTRY_MARKER.to_vec());
        let replacement = concurrent_ciphertext(&host, &backend, "replacement").await;
        backend
            .publish_file(&current_entry, &replacement)
            .await
            .unwrap();

        backend.delete("rotated").await.unwrap();

        assert!(!host.files.lock().unwrap().contains_key(&current_entry));
        assert!(host.files.lock().unwrap().contains_key(&deletion_entry));
        assert!(matches!(
            backend.retrieve("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
    }

    /// A store that publishes after deletion observes an absent current entry
    /// but before deletion publishes its tombstone is ordered before that
    /// tombstone. Retiring the tombstone must not reveal the older store.
    #[tokio::test]
    async fn file_backend_delete_preserves_store_published_before_tombstone() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend.entry_path("rotated").await.unwrap();
        let deletion_entry = backend.deletion_path("rotated");
        host.files.lock().unwrap().insert(
            legacy_path(&host, "rotated", SECRET_SUFFIX),
            b"retired".to_vec(),
        );
        let replacement = concurrent_ciphertext(&host, &backend, "replacement").await;
        host.insertion_after_exists
            .lock()
            .unwrap()
            .insert(current_entry.clone(), (current_entry.clone(), replacement));

        backend.delete("rotated").await.unwrap();

        {
            let files = host.files.lock().unwrap();
            assert!(files.contains_key(&current_entry));
            assert!(files.contains_key(&deletion_entry));
        }
        assert_eq!(
            backend.retrieve("rotated").await.unwrap().as_bytes(),
            b"replacement"
        );
    }

    /// Stores make their current entry authoritative without erasing the
    /// durable marker that prevents a later absence from reviving fallback.
    #[tokio::test]
    async fn file_backend_store_preserves_legacy_suppression_marker() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let deletion_entry = backend.deletion_path("rotated");
        host.files
            .lock()
            .unwrap()
            .insert(deletion_entry.clone(), DELETED_ENTRY_MARKER.to_vec());

        backend
            .store("rotated", &"replacement".into())
            .await
            .unwrap();

        assert!(host.files.lock().unwrap().contains_key(&deletion_entry));
        assert_eq!(
            backend.retrieve("rotated").await.unwrap().as_bytes(),
            b"replacement"
        );
    }

    /// Deletion requires directory authority, not permission to read the
    /// encrypted payload that is about to be unlinked.
    #[tokio::test]
    async fn file_backend_delete_removes_unreadable_current_entry() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", &"current".into()).await.unwrap();
        let current_entry = backend.entry_path("rotated").await.unwrap();
        host.deny_read.lock().unwrap().insert(current_entry.clone());

        backend.delete("rotated").await.unwrap();

        assert!(!host.files.lock().unwrap().contains_key(&current_entry));
    }

    /// Metadata-only operations on the historical default store must not
    /// open an entry merely to distinguish ciphertext from an internal
    /// deletion marker.
    #[tokio::test]
    async fn file_backend_metadata_operations_never_read_current_ciphertext() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("protected", &"current".into()).await.unwrap();
        let current_entry = backend.entry_path("protected").await.unwrap();
        host.deny_read.lock().unwrap().insert(current_entry.clone());
        *host.entry_read_count.lock().unwrap() = 0;

        assert!(backend.exists("protected").await.unwrap());
        assert!(
            backend
                .list()
                .await
                .unwrap()
                .contains(&"protected".to_string())
        );
        backend.delete("protected").await.unwrap();

        assert_eq!(*host.entry_read_count.lock().unwrap(), 0);
        assert!(!host.files.lock().unwrap().contains_key(&current_entry));
    }

    /// A completed deletion leaves neither location available for a retry.
    #[tokio::test]
    async fn file_backend_repeated_delete_after_legacy_cleanup_returns_not_found() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        host.files.lock().unwrap().insert(
            legacy_path(&host, "rotated", SECRET_SUFFIX),
            b"retired".to_vec(),
        );

        backend.delete("rotated").await.unwrap();
        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
    }

    /// Canonical directory aliases share one entry. Deletion must unlink it
    /// once so a replacement stored after that unlink remains authoritative.
    #[tokio::test]
    async fn file_backend_alias_delete_preserves_concurrent_replacement() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", &"current".into()).await.unwrap();
        let current_dir = backend.storage_dir();
        let legacy_dir = host.legacy_file_store_dir.as_ref().unwrap().clone();
        let canonical_dir = PathBuf::from("/canonical/shared-file-store");
        host.aliases
            .lock()
            .unwrap()
            .insert(current_dir, canonical_dir.clone());
        host.aliases
            .lock()
            .unwrap()
            .insert(legacy_dir.clone(), canonical_dir);

        let current_entry = backend.entry_path("rotated").await.unwrap();
        let legacy_entry = legacy_dir.join(format!("{}.enc", hex_encode(b"rotated")));
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry, b"same aliased entry".to_vec());
        let replacement = concurrent_ciphertext(&host, &backend, "replacement").await;
        host.replacement_after_delete
            .lock()
            .unwrap()
            .insert(current_entry, replacement);
        *host.rename_count.lock().unwrap() = 0;

        backend.delete("rotated").await.unwrap();

        assert_eq!(*host.rename_count.lock().unwrap(), 0);
        assert!(
            !host
                .files
                .lock()
                .unwrap()
                .contains_key(&backend.deletion_path("rotated"))
        );
        assert_eq!(
            backend.retrieve("rotated").await.unwrap().as_bytes(),
            b"replacement"
        );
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
        backend.store("alpha", &"val-a".into()).await.unwrap();
        backend.store("beta", &"val-b".into()).await.unwrap();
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
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("alpha", &"value".into()).await.unwrap();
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
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("alpha", &"value".into()).await.unwrap();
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
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("alpha", &"value".into()).await.unwrap();
        let locked = storage.join(format!("{}.sec", hex_encode(b"locked")));
        host.write_file(&locked, b"opaque", 0o600).await.unwrap();
        host.deny_read.lock().unwrap().insert(locked);

        let mut names = backend.list().await.unwrap();
        names.sort();
        assert_eq!(names, ["alpha", "locked"]);
    }

    /// A host that cannot read without following links cannot list the
    /// store: `list` fails with its `ENOTSUP` instead of silently omitting
    /// every established-name (`.enc`) entry as unreadable.
    #[tokio::test]
    async fn list_propagates_an_unsupported_regular_file_read_for_established_entries() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("alpha", &"value".into()).await.unwrap();
        assert!(
            host.files
                .lock()
                .unwrap()
                .contains_key(&storage.join(format!("{}{SECRET_SUFFIX}", hex_encode(b"alpha"))))
        );
        *host.regular_reads_unsupported.lock().unwrap() = true;

        let result = backend.list().await;
        assert!(
            matches!(&result, Err(err) if has_fs_code(err, "ENOTSUP")),
            "list must report the unsupported read, got {result:?}"
        );
    }

    /// As above for a secret-only (`.sec`) entry: an unsupported read is not
    /// one unreadable entry, so it is reported rather than listed blindly.
    #[tokio::test]
    async fn list_propagates_an_unsupported_regular_file_read_for_secret_only_entries() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("alpha", &"value".into()).await.unwrap();
        let only = storage.join(format!("{}{SECRET_ONLY_SUFFIX}", hex_encode(b"only")));
        host.write_file(&only, b"opaque", 0o600).await.unwrap();
        *host.regular_reads_unsupported.lock().unwrap() = true;

        let result = backend.list().await;
        assert!(
            matches!(&result, Err(err) if has_fs_code(err, "ENOTSUP")),
            "list must report the unsupported read, got {result:?}"
        );
    }

    /// `list` only needs to know a secret-only (`.sec`) entry is a regular
    /// file, so it reads it with a zero-byte cap: a non-empty entry is
    /// listed from its `EFBIG` refusal and its contents are never read.
    #[tokio::test]
    async fn list_checks_secret_only_entries_without_reading_them() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("alpha", &"value".into()).await.unwrap();
        let only = storage.join(format!("{}{SECRET_ONLY_SUFFIX}", hex_encode(b"only")));
        host.write_file(&only, b"opaque", 0o600).await.unwrap();
        host.regular_read_caps.lock().unwrap().clear();

        let mut names = backend.list().await.unwrap();
        names.sort();
        assert_eq!(names, ["alpha", "only"]);
        let caps: Vec<u64> = host
            .regular_read_caps
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == &only)
            .map(|(_, cap)| *cap)
            .collect();
        assert_eq!(caps, [0], "the .sec entry must be probed, never read");
    }

    /// An entry larger than the read cap is refused through the bounded
    /// read (`EFBIG`) instead of being buffered whole.
    #[tokio::test]
    async fn retrieve_refuses_an_entry_larger_than_the_read_cap() {
        let host = make_test_host();
        let storage = host.config_dir.join("isolated");
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("alpha", &"value".into()).await.unwrap();
        let entry = storage.join(format!("{}{SECRET_SUFFIX}", hex_encode(b"alpha")));
        let oversized = vec![b'x'; usize::try_from(RECORD_MAX_BYTES).unwrap() + 1];
        host.files.lock().unwrap().insert(entry, oversized);

        let result = backend.retrieve("alpha").await;
        assert!(
            matches!(&result, Err(err) if has_fs_code(err, "EFBIG")),
            "an oversized entry must be refused, got {result:?}"
        );
    }

    // -----------------------------------------------------------------
    // SigningBackend (issue #289)
    // -----------------------------------------------------------------

    /// A configured secret directory must not put an enrolled signing key
    /// at risk when both resources use the same identifier.
    #[tokio::test]
    async fn configured_signing_directory_preserves_enrolled_key() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend
            .generate_signing_key("shared", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let before = backend.get_public_key("shared").await.unwrap();
        let identity = signing.join("736861726564.sig");
        let envelope = host.read_file(&identity).await.unwrap();
        assert!(!backend.exists("shared").await.unwrap());
        assert!(backend.list().await.unwrap().is_empty());
        backend.store("shared", &"secret".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"secret"
        );
        assert_eq!(backend.list().await.unwrap(), ["shared"]);
        backend.delete("shared").await.unwrap();
        assert!(
            !host
                .file_exists(&signing.join("736861726564.sec"))
                .await
                .unwrap()
        );
        assert_eq!(host.read_file(&identity).await.unwrap(), envelope);
        let after = backend.get_public_key("shared").await.unwrap();
        assert_eq!(before.public_key_pem, after.public_key_pem);
        let enrolled = backend.get_public_key("shared").await.unwrap();
        backend
            .sign_for_key("shared", &enrolled.kid, enrolled.algorithm, b"message")
            .await
            .unwrap();
    }

    /// Missing or invalid wrapping state must not destroy an enrolled identity.
    #[tokio::test]
    async fn shared_store_delete_preserves_identity_with_missing_or_malformed_wrap() {
        for replacement in [
            None,
            Some(b"invalid".as_slice()),
            Some(b"vkkey1:argon2id:bad".as_slice()),
            Some(b"vkkey1:argon2id:8:1:1:!!!:!:!".as_slice()),
            Some(b"vkkey1:argon2id:8:1:1:AA==:AA==:AA==".as_slice()),
        ] {
            let host = make_test_host();
            let signing = host.config_dir.join("signing");
            let mut config = default_backend_entries();
            config[0].path = Some(signing.display().to_string());
            let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
            let before = seed_legacy_signing_identity(&backend, host.as_ref(), "shared").await;
            backend
                .store("shared", &"replacement".into())
                .await
                .unwrap();
            let wrap = host.config_dir.join(".keys.wrap");
            let original = host.read_file(&wrap).await.unwrap();
            let established = signing.join("736861726564.enc");
            let identity = host.read_file(&established).await.unwrap();
            match replacement {
                Some(bytes) => host.write_file(&wrap, bytes, 0o600).await.unwrap(),
                None => host.delete_file(&wrap).await.unwrap(),
            }
            let error = backend.delete("shared").await.unwrap_err();
            assert!(matches!(error, VaultError::Filesystem { .. }));
            assert!(error.to_string().contains("Restore .keys.wrap"));
            assert_eq!(host.read_file(&established).await.unwrap(), identity);
            assert_eq!(
                backend.retrieve("shared").await.unwrap().as_bytes(),
                b"replacement"
            );
            host.write_file(&wrap, &original, 0o600).await.unwrap();
            assert_eq!(
                backend
                    .get_public_key("shared")
                    .await
                    .unwrap()
                    .public_key_pem,
                before.public_key_pem
            );
            let enrolled = backend.get_public_key("shared").await.unwrap();
            backend
                .sign_for_key("shared", &enrolled.kid, enrolled.algorithm, b"message")
                .await
                .unwrap();
        }
    }

    /// An unreadable signing key leaves ownership uncertain and both entries intact.
    #[tokio::test]
    async fn shared_store_delete_refuses_unreadable_signing_key() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        let established = signing.join("736861726564.enc");
        let identity = encrypt_legacy_envelope(&[3; 32], "identity");
        host.write_file(&established, identity.as_bytes(), 0o600)
            .await
            .unwrap();
        let wrap = host.config_dir.join(".keys.wrap");
        host.write_file(&wrap, &[9; 32], 0o600).await.unwrap();
        host.deny_read.lock().unwrap().insert(wrap);
        let error = backend.delete("shared").await.unwrap_err();
        assert!(matches!(error, VaultError::Filesystem { .. }));
        let message = error.to_string();
        assert!(message.contains("Cannot classify"));
        assert!(message.contains("signing"));
        assert!(message.contains("retry"));
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"replacement"
        );
        assert_eq!(
            host.read_file(&established).await.unwrap(),
            identity.as_bytes()
        );
    }

    /// A known secret or bytes that cannot encode an envelope need no signing key.
    #[tokio::test]
    async fn shared_store_delete_unambiguous_entries_without_wrapping_key() {
        for data in [
            None,
            Some(b"not an envelope".as_slice()),
            Some(&[0xff, 0xfe][..]),
        ] {
            let host = make_test_host();
            let signing = host.config_dir.join("signing");
            let mut config = default_backend_entries();
            config[0].path = Some(signing.display().to_string());
            let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
            backend
                .store("shared", &"replacement".into())
                .await
                .unwrap();
            let entry = signing.join("736861726564.enc");
            let secret = encrypt_gcm(
                &host.read_file(&signing.join(KEY_FILE)).await.unwrap(),
                "shared",
                b"old",
            )
            .unwrap();
            host.write_file(&entry, data.unwrap_or(secret.as_bytes()), 0o600)
                .await
                .unwrap();
            host.deny_read
                .lock()
                .unwrap()
                .insert(host.config_dir.join(".keys.wrap"));
            backend.delete("shared").await.unwrap();
            assert!(!host.file_exists(&entry).await.unwrap());
            assert!(
                !host
                    .file_exists(&entry.with_extension("sec"))
                    .await
                    .unwrap()
            );
        }
    }

    /// A repair key that authenticates the identity can protect it on its own.
    #[tokio::test]
    async fn shared_store_delete_preserves_identity_proven_by_repair_key() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        seed_legacy_signing_identity(&backend, host.as_ref(), "shared").await;
        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        let active = host.config_dir.join(".keys.wrap");
        let original = host.read_file(&active).await.unwrap();
        host.write_file(&host.config_dir.join(".keys.wrap.r"), &original, 0o600)
            .await
            .unwrap();
        host.delete_file(&active).await.unwrap();
        backend.delete("shared").await.unwrap();
        host.write_file(&active, &original, 0o600).await.unwrap();
        let enrolled = backend.get_public_key("shared").await.unwrap();
        backend
            .sign_for_key("shared", &enrolled.kid, enrolled.algorithm, b"message")
            .await
            .unwrap();
        assert!(
            !host
                .file_exists(&signing.join("736861726564.sec"))
                .await
                .unwrap()
        );
    }

    /// An invalid repair candidate is named when it prevents safe classification.
    #[tokio::test]
    async fn shared_store_delete_reports_invalid_repair_key() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        let entry = signing.join("736861726564.enc");
        let envelope = encrypt_legacy_envelope(&[3; 32], "unknown");
        host.write_file(&entry, envelope.as_bytes(), 0o600)
            .await
            .unwrap();
        host.write_file(&host.config_dir.join(".keys.wrap"), &[9; 32], 0o600)
            .await
            .unwrap();
        host.write_file(&host.config_dir.join(".keys.wrap.r"), b"invalid", 0o600)
            .await
            .unwrap();
        let error = backend.delete("shared").await.unwrap_err();
        assert!(error.to_string().contains(".keys.wrap.r"));
        assert!(error.to_string().contains("Restore .keys.wrap"));
        assert_eq!(host.read_file(&entry).await.unwrap(), envelope.as_bytes());
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"replacement"
        );
    }

    /// A wrapped signing key must be unlocked before either file can be removed.
    #[tokio::test]
    async fn shared_store_delete_unlocks_wrapped_signing_key() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        let unlock =
            crate::backend::KeyUnlock::with_passphrase("correct".to_string()).with_cost(8, 1);
        *host.unlock.lock().unwrap() = unlock.clone();
        seed_legacy_signing_identity(&backend, host.as_ref(), "shared").await;
        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        let established = signing.join("736861726564.enc");
        let original = host.read_file(&established).await.unwrap();
        *host.unlock.lock().unwrap() =
            crate::backend::KeyUnlock::with_passphrase("wrong".to_string()).with_cost(8, 1);
        let error = backend.delete("shared").await.unwrap_err();
        assert!(matches!(error, VaultError::Filesystem { .. }));
        assert!(error.to_string().contains("retry deletion"));
        assert_eq!(host.read_file(&established).await.unwrap(), original);
        assert!(
            host.file_exists(&established.with_extension("sec"))
                .await
                .unwrap()
        );
        *host.unlock.lock().unwrap() = crate::backend::KeyUnlock::locked();
        assert!(backend.delete("shared").await.is_err());
        assert_eq!(host.read_file(&established).await.unwrap(), original);
        *host.unlock.lock().unwrap() = unlock;
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&established).await.unwrap(), original);
        assert!(
            !host
                .file_exists(&established.with_extension("sec"))
                .await
                .unwrap()
        );
    }

    /// A replacement with no older entry does not need the signing key.
    #[tokio::test]
    async fn shared_store_delete_without_older_entry_skips_signing_key() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        let wrap = host.config_dir.join(".keys.wrap");
        host.write_file(&wrap, &[9; 32], 0o600).await.unwrap();
        host.deny_read.lock().unwrap().insert(wrap);
        backend.delete("shared").await.unwrap();
        assert!(
            !host
                .file_exists(&signing.join("736861726564.sec"))
                .await
                .unwrap()
        );
    }

    /// Removing a replacement must retire a legacy value even when only the
    /// earlier store key can authenticate it.
    #[tokio::test]
    async fn shared_store_delete_cannot_revive_legacy_secret_after_key_restore() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        let key_path = signing.join(KEY_FILE);
        host.write_file(&host.config_dir.join(".keys.wrap"), &[9; 32], 0o600)
            .await
            .unwrap();
        let established = signing.join("736861726564.enc");
        let old_key = Zeroizing::new([42; GCM_KEY_BYTES]);
        let current_key = Zeroizing::new([27; GCM_KEY_BYTES]);
        host.write_file(&key_path, old_key.as_ref(), 0o600)
            .await
            .unwrap();
        let stale = encrypt_gcm(old_key.as_ref(), "shared", b"old value").unwrap();
        host.write_file(&established, stale.as_bytes(), 0o600)
            .await
            .unwrap();
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"old value"
        );

        host.write_file(&key_path, current_key.as_ref(), 0o600)
            .await
            .unwrap();
        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"replacement"
        );
        assert_eq!(
            host.read_file(&established).await.unwrap(),
            stale.as_bytes()
        );

        backend.delete("shared").await.unwrap();
        host.write_file(&key_path, old_key.as_ref(), 0o600)
            .await
            .unwrap();
        assert!(matches!(
            backend.retrieve("shared").await,
            Err(VaultError::SecretNotFound { .. })
        ));
        assert!(!host.file_exists(&established).await.unwrap());
        assert!(
            !host
                .file_exists(&established.with_extension("sec"))
                .await
                .unwrap()
        );
    }

    /// A damaged same-name envelope cannot block revocation or authorize
    /// removal of any other ID's established entry.
    #[tokio::test]
    async fn shared_store_delete_removes_only_the_matching_damaged_entry() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        let established = signing.join("736861726564.enc");
        let unrelated = signing.join("73686172656432.enc");
        let damaged = b"damaged envelope";
        host.write_file(&established, damaged, 0o600).await.unwrap();
        host.write_file(&unrelated, damaged, 0o600).await.unwrap();

        // If cleanup fails, the replacement stays readable and the caller can retry.
        host.deny_delete.lock().unwrap().insert(established.clone());
        let error = backend.delete("shared").await.unwrap_err();
        assert!(matches!(error, VaultError::Filesystem { .. }));
        let message = error.to_string();
        assert!(message.contains("Failed to delete older secret file"));
        assert!(message.contains("Permission denied"));
        assert!(message.contains("Check the file and directory permissions and retry deletion."));
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"replacement"
        );
        host.deny_delete.lock().unwrap().remove(&established);

        backend.delete("shared").await.unwrap();
        assert!(!host.file_exists(&established).await.unwrap());
        assert!(
            !host
                .file_exists(&established.with_extension("sec"))
                .await
                .unwrap()
        );
        assert_eq!(host.read_file(&unrelated).await.unwrap(), damaged);
    }

    /// The master key of a configured store lives in that directory, and
    /// secret-only `.sec` entries are sealed under it just as `.enc` entries
    /// are. Losing that key must not let a later write mint a fresh one that
    /// orphans them, whichever suffix the existing records use.
    #[tokio::test]
    async fn configured_store_refuses_to_recreate_a_key_under_existing_records() {
        for directory in ["/custom/file", "/test/config/signing"] {
            let host = make_test_host();
            let mut config = default_backend_entries();
            config[0].path = Some(directory.to_string());
            let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
            backend.store("record", &"secret".into()).await.unwrap();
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

            let err = backend.store("another", &"value".into()).await.unwrap_err();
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
        let envelope = encrypt_gcm(&unknown_key, "test-id", b"unknown-owner").unwrap();
        for (directory, refused) in [("/custom/file", true), ("/test/config/signing", true)] {
            let host = make_test_host();
            let mut config = default_backend_entries();
            config[0].path = Some(directory.to_string());
            let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
            let unknown = Path::new(directory).join(format!("{}.enc", hex_encode(b"unknown")));
            host.files
                .lock()
                .unwrap()
                .insert(unknown.clone(), envelope.clone().into_bytes());

            let result = backend.store("fresh", &"value".into()).await;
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
                assert_eq!(
                    backend.retrieve("fresh").await.unwrap().as_bytes(),
                    b"value"
                );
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
                        let mut config = default_backend_entries();
                        config[0].path = Some(directory.to_string());
                        FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap()
                    }
                };
                backend.store("record", &"secret".into()).await.unwrap();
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

                let err = backend.store("another", &"value".into()).await.unwrap_err();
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
            encrypt_gcm(&key, "legacy", b"secret").unwrap().as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        let mut config = default_backend_entries();
        config[0].path = Some(directory.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();

        let err = backend.store("fresh", &"value".into()).await.unwrap_err();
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
        let mut config = default_backend_entries();
        config[0].path = Some(host.config_dir.join("signing").display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend
            .generate_signing_key("identity", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        backend.store("fresh", &"value".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("fresh").await.unwrap().as_bytes(),
            b"value"
        );
        let enrolled = backend.get_public_key("identity").await.unwrap();
        backend
            .sign_for_key("identity", &enrolled.kid, enrolled.algorithm, b"message")
            .await
            .unwrap();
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
        let envelope = encrypt_gcm(&key, "record", b"secret").unwrap();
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
            let mut config = default_backend_entries();
            config[0].path = Some(configured.to_string());
            let backend = FileBackend::from_backend_configs(host, &config[..]).unwrap();
            let layout = backend.storage_layout().await.unwrap();
            assert!(
                layout.signing == SigningOverlap::Shared,
                "{configured} must share the signing directory"
            );
        }

        let host = make_host_on(Platform::Windows, r"C:\cfg");
        let mut config = default_backend_entries();
        config[0].path = Some(r"C:\cfg\secrets".to_string());
        let backend = FileBackend::from_backend_configs(host, &config[..]).unwrap();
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
        let mut config = default_backend_entries();
        config[0].path = Some(r"c:\CFG\secrets".to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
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

        backend.store("alpha", &"secret".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("alpha").await.unwrap().as_bytes(),
            b"secret"
        );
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
        let mut isolated_config = default_backend_entries();
        isolated_config[0].path = Some(isolated.display().to_string());
        let isolated_backend =
            FileBackend::from_backend_configs(host.clone(), &isolated_config[..]).unwrap();
        isolated_backend
            .store("shared", &"secret-value".into())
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

        let mut shared_config = default_backend_entries();
        shared_config[0].path = Some(signing.display().to_string());
        let shared_backend =
            FileBackend::from_backend_configs(host.clone(), &shared_config[..]).unwrap();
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
            shared_backend.retrieve("shared").await.unwrap().as_bytes(),
            b"secret-value"
        );
        let public_key = shared_backend.get_public_key("shared").await.unwrap();
        let signature = shared_backend
            .sign_for_key("shared", &public_key.kid, public_key.algorithm, b"payload")
            .await
            .unwrap()
            .value;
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
        let mut isolated_config = default_backend_entries();
        isolated_config[0].path = Some(isolated.display().to_string());
        let isolated_backend =
            FileBackend::from_backend_configs(host.clone(), &isolated_config[..]).unwrap();
        isolated_backend
            .store("shared", &"secret-value".into())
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

        let mut shared_config = default_backend_entries();
        shared_config[0].path = Some(signing.display().to_string());
        let shared_backend =
            FileBackend::from_backend_configs(host.clone(), &shared_config[..]).unwrap();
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
            shared_backend.retrieve("shared").await.unwrap().as_bytes(),
            b"secret-value"
        );
    }

    /// Issue #517: deleting a damaged established entry must not unlink a
    /// signing identity whose enrollment succeeds after classification. The
    /// second deletion models the client that removes the damaged bytes and
    /// makes the name available while the first deletion is still paused.
    #[tokio::test]
    async fn issue_517_delete_race_preserves_successfully_enrolled_identity() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();

        // Publish wrapping state before the race, as a real installation with
        // existing signing identities would already have done.
        backend
            .generate_signing_key("existing", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        let secret_key = [42; GCM_KEY_BYTES];
        host.write_file(&signing.join(KEY_FILE), &secret_key, 0o600)
            .await
            .unwrap();
        let secret_only = signing.join("736861726564.sec");
        host.write_file(
            &secret_only,
            encrypt_gcm(&secret_key, "shared", b"secret")
                .unwrap()
                .as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        let established = signing.join("736861726564.enc");
        host.write_file(&established, b"damaged", 0o600)
            .await
            .unwrap();

        let pause = Arc::new(OperationPause::new());
        host.after_regular_read
            .lock()
            .unwrap()
            .insert(established.clone(), pause.clone());
        let (deleted, enrolled) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(backend.delete("shared"), async {
                pause.reached.notified().await;
                host.delete_file(&established).await.unwrap();
                // Test the existing ownership defense against enrollment
                // that bypasses this store's exclusive lock.
                let enrolled = signing_store::generate_signing_key(
                    host.as_ref(),
                    "shared",
                    SigningAlgorithm::MlDsa87,
                )
                .await;
                pause.resume.notify_one();
                enrolled
            })
        })
        .await
        .expect("the issue #517 delete interleaving must finish");

        deleted.unwrap();
        enrolled.unwrap();
        backend.get_public_key("shared").await.unwrap();
        assert!(!host.file_exists(&secret_only).await.unwrap());
    }

    /// Issue #517: a store that selected an established secret must not
    /// overwrite a signing identity enrolled after that selection and before
    /// the store's publication rename.
    #[tokio::test]
    async fn issue_517_store_race_preserves_successfully_enrolled_identity() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        let secret_key = [42; GCM_KEY_BYTES];
        host.write_file(&signing.join(KEY_FILE), &secret_key, 0o600)
            .await
            .unwrap();
        let established = signing.join("736861726564.enc");
        host.write_file(
            &established,
            encrypt_gcm(&secret_key, "shared", b"old secret")
                .unwrap()
                .as_bytes(),
            0o600,
        )
        .await
        .unwrap();

        let pause = Arc::new(OperationPause::new());
        host.before_rename
            .lock()
            .unwrap()
            .insert(established.clone(), pause.clone());
        let (stored, enrolled) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let value = SecretValue::from("new secret");
            tokio::join!(backend.store("shared", &value), async {
                pause.reached.notified().await;
                host.delete_file(&established).await.unwrap();
                // Exercise the pre-publication ownership defense against a
                // signing writer that does not take the store lock.
                let enrolled = signing_store::generate_signing_key(
                    host.as_ref(),
                    "shared",
                    SigningAlgorithm::MlDsa87,
                )
                .await;
                pause.resume.notify_one();
                enrolled
            })
        })
        .await
        .expect("the issue #517 store interleaving must finish");

        stored.unwrap();
        enrolled.unwrap();
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"new secret"
        );
        backend.get_public_key("shared").await.unwrap();
    }

    /// Legacy `.enc` credentials and signing keys must remain distinguishable
    /// in a shared directory even though their envelope format is identical.
    #[tokio::test]
    async fn shared_store_lists_and_removes_only_authenticated_secrets() {
        let host = make_test_host();
        let signing = host.config_dir.join("signing");
        let mut config = default_backend_entries();
        config[0].path = Some(signing.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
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
            encrypt_gcm(key.as_ref(), "legacy", b"value")
                .unwrap()
                .as_bytes(),
            0o600,
        )
        .await
        .unwrap();

        assert!(backend.exists("legacy").await.unwrap());
        assert_eq!(backend.list().await.unwrap(), ["legacy"]);
        assert_eq!(
            backend.retrieve("legacy").await.unwrap().as_bytes(),
            b"value"
        );
        backend.store("legacy", &"updated".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("legacy").await.unwrap().as_bytes(),
            b"updated"
        );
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
        let enrolled = backend.get_public_key("identity").await.unwrap();
        backend
            .sign_for_key("identity", &enrolled.kid, enrolled.algorithm, b"message")
            .await
            .unwrap();
    }

    /// Detached signing envelopes retain their ownership if the signing alias
    /// later returns, even when a secret uses the same ID in the meantime.
    #[tokio::test]
    async fn detached_signing_envelope_stays_outside_secret_namespace() {
        let host = make_test_host();
        let original = FileBackend::new(host.clone());
        let public = seed_legacy_signing_identity(&original, host.as_ref(), "shared").await;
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
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();

        assert!(!backend.exists("shared").await.unwrap());
        assert!(backend.list().await.unwrap().is_empty());
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::SecretNotFound { .. }
        ));
        backend.store("shared", &"secret".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"secret"
        );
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
        let envelope = encrypt_legacy_envelope(v1_key.as_ref(), ED25519_PKCS8_PEM).into_bytes();
        let storage = host.config_dir.join("isolated");
        let detached_entry = storage.join("736861726564.enc");
        host.write_file(&detached_entry, &envelope, 0o600)
            .await
            .unwrap();
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();

        assert!(!backend.exists("shared").await.unwrap());
        assert!(backend.list().await.unwrap().is_empty());
        assert!(matches!(
            backend.delete("shared").await.unwrap_err(),
            VaultError::SecretNotFound { .. }
        ));
        backend.store("shared", &"secret".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"secret"
        );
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
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        // Active wrapping state requires per-entry authentication.
        backend
            .generate_signing_key("identity", SigningAlgorithm::MlDsa87)
            .await
            .unwrap();
        backend.store("alpha", &"a".into()).await.unwrap();
        backend.store("beta", &"b".into()).await.unwrap();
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
        backend.store("ordinary", &"value".into()).await.unwrap();
        seed_legacy_signing_identity(&backend, host.as_ref(), "shared").await;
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
        backend.store("shared", &"secret".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"secret"
        );
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);
        assert_eq!(
            backend.retrieve("ordinary").await.unwrap().as_bytes(),
            b"value"
        );
    }

    /// An unreadable legacy entry is indeterminate once signing wrapping
    /// state exists. Destructive operations must preserve it rather than use
    /// a failed ownership read as permission to overwrite or delete it.
    #[tokio::test]
    async fn implicit_default_preserves_an_unreadable_ambiguous_envelope() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("ordinary", &"value".into()).await.unwrap();
        seed_legacy_signing_identity(&backend, host.as_ref(), "shared").await;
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
            backend
                .store("shared", &"replacement".into())
                .await
                .unwrap_err(),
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
        backend.store("ordinary", &"value".into()).await.unwrap();
        seed_legacy_signing_identity(&backend, host.as_ref(), "shared").await;
        let wrap_path = host.config_dir.join(".keys.wrap");
        let candidate_path = host.config_dir.join(".keys.wrap.r");
        let wrap_key = host.read_file(&wrap_path).await.unwrap();
        host.delete_file(&wrap_path).await.unwrap();
        host.write_file(&candidate_path, &wrap_key, 0o600)
            .await
            .unwrap();

        assert_eq!(
            backend.retrieve("ordinary").await.unwrap().as_bytes(),
            b"value"
        );
        backend.store("ordinary", &"updated".into()).await.unwrap();
        assert_eq!(
            backend.retrieve("ordinary").await.unwrap().as_bytes(),
            b"updated"
        );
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
        backend.store("shared", &"secret".into()).await.unwrap();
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
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("shared", &"original".into()).await.unwrap();

        let established = storage.join("736861726564.enc");
        let wrong_key = Zeroizing::new([42; GCM_KEY_BYTES]);
        host.write_file(
            &established,
            encrypt_gcm(wrong_key.as_ref(), "test-id", b"stale")
                .unwrap()
                .as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        let candidate = host.config_dir.join(".keys.wrap.r");
        host.write_file(&candidate, &[7; GCM_KEY_BYTES], 0o600)
            .await
            .unwrap();

        backend
            .store("shared", &"replacement".into())
            .await
            .unwrap();
        let isolated = storage.join("736861726564.sec");
        assert!(host.file_exists(&isolated).await.unwrap());

        assert!(backend.delete("shared").await.is_err());
        assert_eq!(
            backend.retrieve("shared").await.unwrap().as_bytes(),
            b"replacement"
        );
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
        let mut config = default_backend_entries();
        config[0].path = Some(storage.display().to_string());
        let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
        backend.store("kept", &"value".into()).await.unwrap();
        // A secret-only entry needs no ownership decision and stays listed.
        host.rename_file(&storage.join("6b657074.enc"), &storage.join("6b657074.sec"))
            .await
            .unwrap();

        let foreign = storage.join("666f726569676e.enc");
        let wrong_key = Zeroizing::new([42; GCM_KEY_BYTES]);
        host.write_file(
            &foreign,
            encrypt_gcm(wrong_key.as_ref(), "test-id", b"unknown")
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
        assert!(backend.store("foreign", &"value".into()).await.is_err());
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
        backend.store("ordinary", &"value".into()).await.unwrap();
        seed_legacy_signing_identity(&backend, host.as_ref(), "shared").await;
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
        backend.store("shared", &"secret".into()).await.unwrap();
        backend.delete("shared").await.unwrap();
        assert_eq!(host.read_file(&detached_entry).await.unwrap(), envelope);
    }

    /// A signing lookup outage does not turn a damaged credential into a
    /// missing one or block normal recovery through store and delete.
    #[tokio::test]
    async fn corrupt_legacy_secret_stays_repairable_when_signing_is_unresolvable() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        backend.store("legacy", &"initial".into()).await.unwrap();
        let entry = host.config_dir.join("file/6c6567616379.enc");
        let wrong_key = Zeroizing::new([42; GCM_KEY_BYTES]);
        host.write_file(
            &entry,
            encrypt_gcm(wrong_key.as_ref(), "test-id", b"corruption")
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
        backend
            .store("legacy", &"replacement".into())
            .await
            .unwrap();
        assert_eq!(
            backend.retrieve("legacy").await.unwrap().as_bytes(),
            b"replacement"
        );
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
        backend.store("legacy", &"initial".into()).await.unwrap();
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
            let mut config = default_backend_entries();
            if configured {
                config[0].path = Some(storage.display().to_string());
            }
            let backend = FileBackend::from_backend_configs(host.clone(), &config[..]).unwrap();
            backend.store("healthy", &"value".into()).await.unwrap();
            backend.store("damaged", &"value".into()).await.unwrap();
            let damaged = storage.join(format!("{}.enc", hex_encode(b"damaged")));
            let other_key = [7u8; GCM_KEY_BYTES];
            let foreign = encrypt_gcm(&other_key, "test-id", b"x").unwrap();
            host.write_file(&damaged, foreign.as_bytes(), 0o600)
                .await
                .unwrap();
            let wrap_key = host.config_dir.join(".keys.wrap");
            host.write_file(&wrap_key, &[42; GCM_KEY_BYTES], 0o600)
                .await
                .unwrap();
            host.deny_read.lock().unwrap().insert(wrap_key);

            assert_eq!(
                backend.retrieve("healthy").await.unwrap().as_bytes(),
                b"value"
            );
            assert!(backend.exists("healthy").await.unwrap());
            assert_eq!(backend.list().await.unwrap(), ["healthy"]);
            backend.store("healthy", &"updated".into()).await.unwrap();
            assert_eq!(
                backend.retrieve("healthy").await.unwrap().as_bytes(),
                b"updated"
            );
            backend.delete("healthy").await.unwrap();
            assert!(!backend.exists("healthy").await.unwrap());
            // An entry the secret key cannot authenticate stays undecided.
            assert!(matches!(
                backend.retrieve("damaged").await.unwrap_err(),
                VaultError::Filesystem { .. }
            ));
        }
    }

    /// AC1/AC2: `sign_for_key` on `FileBackend` produces a signature
    /// verifiable against the enrolled key's public half, and the private
    /// key never surfaces through `SecretBackend::retrieve` for the same id
    /// — the signing namespace is entirely separate from the secret store.
    #[tokio::test]
    async fn file_backend_sign_for_key_verifies_and_never_leaks_through_retrieve() {
        let host = make_test_host();
        let backend = FileBackend::new(host);

        backend
            .generate_signing_key("release-key", crate::types::SigningAlgorithm::MlDsa87)
            .await
            .unwrap();

        let public_key = backend.get_public_key("release-key").await.unwrap();
        let message = b"vaultkeeper release artifact";
        let signature = backend
            .sign_for_key(
                "release-key",
                &public_key.kid,
                public_key.algorithm,
                message,
            )
            .await
            .unwrap()
            .value;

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
    async fn file_backend_sign_for_key_unknown_id_is_typed_error() {
        let host = make_test_host();
        let backend = FileBackend::new(host);
        let err = backend
            .sign_for_key(
                "does-not-exist",
                "missing",
                SigningAlgorithm::MlDsa87,
                b"data",
            )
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
