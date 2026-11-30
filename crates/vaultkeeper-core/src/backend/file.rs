//! Encrypted file fallback backend.
//!
//! Stores secrets encrypted with AES-256-GCM. Each secret is stored as an
//! individual encrypted file under `<config_dir>/file/`. A randomly generated
//! 32-byte key stored in a protected file is used for encryption.
//!
//! Encrypted file format (all parts base64-encoded, colon-separated):
//!   `<iv>:<authTag>:<ciphertext>`

use crate::backend::signing_store;
use crate::backend::types::{HostPlatform, ListableBackend, SecretBackend, SigningBackend};
use crate::errors::VaultError;
use crate::types::{SigningAlgorithm, SigningPublicKey};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64ct::{Base64, Encoding};
use std::fmt::Write;
use std::path::PathBuf;
use std::sync::Arc;

const KEY_FILE: &str = ".key";
/// Shared marker that makes current-store deletion authoritative over fallback.
const DELETED_ENTRY_MARKER: &[u8] = b"vaultkeeper:file-deleted:v1\n";
const GCM_IV_BYTES: usize = 12;
const GCM_KEY_BYTES: usize = 32;

/// Encrypted file fallback backend.
///
/// Available on all platforms. Stores secrets as AES-256-GCM encrypted files.
/// Not as secure as OS-native keystores, but provides a portable fallback.
pub struct FileBackend {
    host: Arc<dyn HostPlatform>,
}

impl FileBackend {
    /// Create a new FileBackend using the given host for I/O.
    pub fn new(host: Arc<dyn HostPlatform>) -> Self {
        Self { host }
    }

    fn storage_dir(&self) -> PathBuf {
        self.host.config_dir().join("file")
    }

    fn entry_path(&self, id: &str) -> PathBuf {
        let safe_id = hex_encode(id.as_bytes());
        self.storage_dir().join(format!("{safe_id}.enc"))
    }

    /// Return the pre-#99 path for `id` when the embedding host shares that
    /// lookup location with another VaultKeeper implementation.
    fn legacy_entry_path(&self, id: &str) -> Option<PathBuf> {
        self.host.legacy_file_store_dir().map(|storage_dir| {
            let safe_id = hex_encode(id.as_bytes());
            storage_dir.join(format!("{safe_id}.enc"))
        })
    }

    /// Determine whether current and legacy directories name one store.
    /// Alias detection prevents a marker-plus-unlink sequence from erasing a
    /// replacement written through the other directory name.
    async fn legacy_storage_is_current(&self) -> bool {
        let Some(legacy_dir) = self.host.legacy_file_store_dir() else {
            return false;
        };
        let current_dir = self.storage_dir();
        if legacy_dir == current_dir {
            return true;
        }
        match (
            self.host.canonicalize_path(&current_dir).await,
            self.host.canonicalize_path(legacy_dir).await,
        ) {
            (Ok(current), Ok(legacy)) => current == legacy,
            _ => false,
        }
    }

    /// Classify the current path without treating a deletion marker as data.
    async fn current_entry_state(
        &self,
        entry_path: &std::path::Path,
    ) -> Result<EntryState, VaultError> {
        if !self.host.file_exists(entry_path).await? {
            return Ok(EntryState::Missing);
        }
        match self.host.read_file(entry_path).await {
            Ok(data) if data == DELETED_ENTRY_MARKER => Ok(EntryState::Deleted),
            // Deletion only needs authority over the parent directory. An
            // unreadable ciphertext remains a present entry that can be
            // unlinked, matching the pre-marker deletion contract.
            Ok(_) | Err(_) => Ok(EntryState::Present),
        }
    }

    /// Delete an ordinary current entry while retaining an authoritative
    /// marker that may still be masking data for another client.
    async fn delete_current_entry(
        &self,
        id: &str,
        entry_path: &std::path::Path,
    ) -> Result<(), VaultError> {
        match self.current_entry_state(entry_path).await? {
            EntryState::Present => self.host.delete_file(entry_path).await,
            EntryState::Missing | EntryState::Deleted => Err(VaultError::SecretNotFound {
                message: format!("Secret not found in file store: {id}"),
            }),
        }
    }

    async fn ensure_storage_dir(&self) -> Result<(), VaultError> {
        let sentinel = self.storage_dir().join(".keep");
        if !self.host.file_exists(&sentinel).await.unwrap_or(false) {
            // Write a sentinel file, which forces the host to create parent dirs.
            self.host.write_file(&sentinel, b"", 0o600).await?;
        }
        Ok(())
    }

    async fn get_or_create_key(&self) -> Result<Vec<u8>, VaultError> {
        let key_path = self.storage_dir().join(KEY_FILE);

        match self.host.read_file(&key_path).await {
            Ok(data) if data.len() == GCM_KEY_BYTES => Ok(data),
            Ok(data) => Err(VaultError::Other(format!(
                "Key file has wrong length: expected {GCM_KEY_BYTES}, got {}",
                data.len()
            ))),
            Err(read_err) => {
                // Only create a new key if the key file does not exist.
                // Transient read failures (permissions, IO errors) should be surfaced.
                match self.host.file_exists(&key_path).await {
                    Ok(false) => {
                        // File doesn't exist — generate a new key
                        let mut key = vec![0u8; GCM_KEY_BYTES];
                        getrandom::fill(&mut key).map_err(|e| {
                            VaultError::Other(format!("Failed to generate key: {e}"))
                        })?;
                        self.host.write_file(&key_path, &key, 0o600).await?;
                        Ok(key)
                    }
                    // Whether the exists-probe found the key file or itself
                    // failed, the definitive signal is the original read
                    // failure — the probe is only a best-effort disambiguation
                    // step and a probe failure must not mask or replace it.
                    Ok(true) | Err(_) => Err(read_err),
                }
            }
        }
    }

    /// Atomically replace the current entry with a deletion marker.
    ///
    /// The same-directory stage prevents the write from following a current
    /// symlink into legacy storage and prevents readers from observing a
    /// partial marker. Stores may subsequently overwrite the marker normally.
    async fn publish_deletion_marker(
        &self,
        entry_path: &std::path::Path,
    ) -> Result<(), VaultError> {
        self.ensure_storage_dir().await?;
        let mut random = [0_u8; 9];
        getrandom::fill(&mut random).map_err(|error| {
            VaultError::Other(format!("Failed to generate stage name: {error}"))
        })?;
        let stage_path = self
            .storage_dir()
            .join(format!(".delete-{}", hex_encode(&random)));
        self.host
            .write_file(&stage_path, DELETED_ENTRY_MARKER, 0o600)
            .await?;
        match self.host.rename_file(&stage_path, entry_path).await {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = self.host.delete_file(&stage_path).await;
                Err(error)
            }
        }
    }
}

/// Semantic state of the current entry used to control legacy fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryState {
    Missing,
    Deleted,
    Present,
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

fn decrypt_gcm(key: &[u8], encoded: &str) -> Result<String, VaultError> {
    let parts: Vec<&str> = encoded.split(':').collect();
    if parts.len() != 3 {
        return Err(VaultError::Other(
            "Invalid encrypted file format: expected iv:authTag:ciphertext".to_string(),
        ));
    }

    let iv = Base64::decode_vec(parts[0])
        .map_err(|e| VaultError::Other(format!("Invalid IV base64: {e}")))?;
    if iv.len() != GCM_IV_BYTES {
        return Err(VaultError::Other(format!(
            "AES-GCM IV must be {} bytes, got {}",
            GCM_IV_BYTES,
            iv.len()
        )));
    }
    let auth_tag = Base64::decode_vec(parts[1])
        .map_err(|e| VaultError::Other(format!("Invalid auth tag base64: {e}")))?;
    if auth_tag.len() != 16 {
        return Err(VaultError::Other(format!(
            "AES-GCM auth tag must be 16 bytes, got {}",
            auth_tag.len()
        )));
    }
    let ciphertext = Base64::decode_vec(parts[2])
        .map_err(|e| VaultError::Other(format!("Invalid ciphertext base64: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Other(format!("Invalid key: {e}")))?;
    let nonce = Nonce::from_slice(&iv);

    // Reconstruct the ciphertext+tag format that aes-gcm expects
    let mut combined = ciphertext;
    combined.extend_from_slice(&auth_tag);

    let plaintext = cipher
        .decrypt(nonce, combined.as_slice())
        .map_err(|e| VaultError::Other(format!("Decryption failed: {e}")))?;

    String::from_utf8(plaintext)
        .map_err(|e| VaultError::Other(format!("Decrypted data is not valid UTF-8: {e}")))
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

/// Hex-decode a string back to bytes.
fn hex_decode(hex: &str) -> Result<Vec<u8>, VaultError> {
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
        let key = self.get_or_create_key().await?;
        let encrypted = encrypt_gcm(&key, secret)?;
        let entry_path = self.entry_path(id);
        self.host
            .write_file(&entry_path, encrypted.as_bytes(), 0o600)
            .await
    }

    async fn retrieve(&self, id: &str) -> Result<String, VaultError> {
        let entry_path = self.entry_path(id);

        // Only a genuine "entry does not exist" should surface as
        // SecretNotFound. Any other read failure (e.g. EACCES/EPERM, surfaced
        // by the host as a typed VaultError::Filesystem) must propagate
        // unchanged so callers can tell "missing" apart from "unreadable".
        //
        // The exists-probe below exists solely to disambiguate; if the probe
        // itself fails, that is not a more informative signal than the read
        // failure we already have — the caller asked to read a secret, not
        // to check for its existence, so a probe failure must not mask or
        // replace the original read error.
        let data = match self.host.read_file(&entry_path).await {
            Ok(data) => data,
            Err(read_err) => {
                return match self.host.file_exists(&entry_path).await {
                    Ok(false) => Err(VaultError::SecretNotFound {
                        message: format!("Secret not found in file store: {id}"),
                    }),
                    Ok(true) | Err(_) => Err(read_err),
                };
            }
        };

        if data == DELETED_ENTRY_MARKER {
            return Err(VaultError::SecretNotFound {
                message: format!("Secret not found in file store: {id}"),
            });
        }

        // A stored entry is always `iv:authTag:ciphertext` UTF-8 text (see
        // module docs); invalid UTF-8 means the on-disk entry is corrupted,
        // the same class of failure as a bad auth tag below — type it the
        // same way rather than as a generic `Other`.
        let encoded = String::from_utf8(data).map_err(|e| VaultError::Decryption {
            message: format!("Encrypted file is not valid UTF-8: {e}"),
            path: entry_path.display().to_string(),
        })?;

        let key = self.get_or_create_key().await?;
        decrypt_gcm(&key, &encoded).map_err(|e| VaultError::Decryption {
            message: format!("Failed to decrypt secret: {e}"),
            path: entry_path.display().to_string(),
        })
    }

    async fn delete(&self, id: &str) -> Result<(), VaultError> {
        let entry_path = self.entry_path(id);
        let Some(legacy_entry_path) = self.legacy_entry_path(id) else {
            return self.delete_current_entry(id, &entry_path).await;
        };

        if self.legacy_storage_is_current().await {
            return self.delete_current_entry(id, &entry_path).await;
        }

        let legacy_exists = self.host.file_exists(&legacy_entry_path).await?;
        if legacy_exists {
            // Publish before inspecting the current entry. Besides closing
            // the fallback window, rename can safely replace a current
            // symlink that ordinary existence and read probes cannot resolve.
            self.publish_deletion_marker(&entry_path).await?;
            self.host.delete_file(&legacy_entry_path).await?;
            return Ok(());
        }

        self.delete_current_entry(id, &entry_path).await
    }

    async fn exists(&self, id: &str) -> Result<bool, VaultError> {
        let entry_path = self.entry_path(id);
        if !self.host.file_exists(&entry_path).await? {
            return Ok(false);
        }
        Ok(self.host.read_file(&entry_path).await? != DELETED_ENTRY_MARKER)
    }
}

/// Signing keys are a distinct resource from secrets (see [`SigningBackend`]'s
/// docs): each Ed25519 private key is sealed as its own AES-256-GCM envelope
/// under `<config_dir>/signing/`, never under this backend's `file/` secret
/// storage or `keys.enc`, and never returned from `sign_with_key` — only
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

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ListableBackend for FileBackend {
    async fn list(&self) -> Result<Vec<String>, VaultError> {
        let storage_dir = self.storage_dir();
        let filenames = self.host.list_dir(&storage_dir).await?;

        let mut names = Vec::new();
        for filename in &filenames {
            if let Some(hex_name) = filename.strip_suffix(".enc")
                && let Ok(bytes) = hex_decode(hex_name)
                && let Ok(name) = String::from_utf8(bytes)
            {
                let entry_path = storage_dir.join(filename);
                if matches!(
                    self.host.read_file(&entry_path).await,
                    Ok(data) if data == DELETED_ENTRY_MARKER
                ) {
                    continue;
                }
                names.push(name);
            }
        }
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        let encrypted = encrypt_gcm(&key, "hello secret").unwrap();
        let decrypted = decrypt_gcm(&key, &encrypted).unwrap();
        assert_eq!(decrypted, "hello secret");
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
        config_dir: PathBuf,
        legacy_file_store_dir: Option<PathBuf>,
        deny_read: Mutex<HashSet<PathBuf>>,
        deny_delete: Mutex<HashSet<PathBuf>>,
        deny_exists: Mutex<HashSet<PathBuf>>,
        canonical_paths: Mutex<HashMap<PathBuf, PathBuf>>,
        rename_count: Mutex<usize>,
        replacement_after_delete: Mutex<HashMap<PathBuf, Vec<u8>>>,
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

            match self.files.lock().unwrap().entry(path.to_path_buf()) {
                Entry::Occupied(_) => Ok(false),
                Entry::Vacant(entry) => {
                    entry.insert(content.to_vec());
                    Ok(true)
                }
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
            Ok(self.files.lock().unwrap().contains_key(path))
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
            Ok(())
        }
        async fn rename_file(&self, from: &Path, to: &Path) -> Result<(), VaultError> {
            *self.rename_count.lock().unwrap() += 1;
            let data = self.read_file(from).await?;
            self.write_file(to, &data, 0o600).await?;
            self.delete_file(from).await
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
        fn legacy_file_store_dir(&self) -> Option<&Path> {
            self.legacy_file_store_dir.as_deref()
        }
        async fn canonicalize_path(&self, path: &Path) -> Result<PathBuf, VaultError> {
            Ok(self
                .canonical_paths
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .unwrap_or_else(|| path.to_path_buf()))
        }
    }

    fn make_test_host() -> Arc<TestHost> {
        Arc::new(TestHost {
            files: Mutex::new(HashMap::new()),
            config_dir: PathBuf::from("/test/config"),
            legacy_file_store_dir: None,
            deny_read: Mutex::new(HashSet::new()),
            deny_delete: Mutex::new(HashSet::new()),
            deny_exists: Mutex::new(HashSet::new()),
            canonical_paths: Mutex::new(HashMap::new()),
            rename_count: Mutex::new(0),
            replacement_after_delete: Mutex::new(HashMap::new()),
        })
    }

    /// Build a host whose current and pre-#99 file stores are distinct.
    fn make_test_host_with_legacy_store() -> Arc<TestHost> {
        Arc::new(TestHost {
            files: Mutex::new(HashMap::new()),
            config_dir: PathBuf::from("/test/config"),
            legacy_file_store_dir: Some(PathBuf::from("/test/.vaultkeeper/file")),
            deny_read: Mutex::new(HashSet::new()),
            deny_delete: Mutex::new(HashSet::new()),
            deny_exists: Mutex::new(HashSet::new()),
            canonical_paths: Mutex::new(HashMap::new()),
            rename_count: Mutex::new(0),
            replacement_after_delete: Mutex::new(HashMap::new()),
        })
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
        let entry_path = backend.entry_path("locked-secret");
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
        let entry_path = backend.entry_path("probe-fails");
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

    /// Regression test for PR #135 review feedback: `get_or_create_key()` has
    /// the identical read-failure / exists-probe-failure pattern as
    /// `retrieve()` — a failing exists-probe must not mask the original
    /// failure to read an existing key file.
    #[tokio::test]
    async fn get_or_create_key_read_failure_survives_exists_probe_failure() {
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
        host.deny_exists.lock().unwrap().insert(key_path);

        let err = backend.get_or_create_key().await.unwrap_err();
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
        let entry_path = backend.entry_path("locked-delete");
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
        let entry_path = backend.entry_path("corrupt-me");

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
        let entry_path = backend.entry_path("garbled");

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

    /// Deletion must cover every lookup location shared with the TypeScript
    /// SDK so reopening through that SDK cannot reveal a retired value.
    #[tokio::test]
    async fn file_backend_delete_removes_current_and_legacy_copies() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", "current").await.unwrap();
        let legacy_entry = host
            .legacy_file_store_dir
            .as_ref()
            .unwrap()
            .join(format!("{}.enc", hex_encode(b"rotated")));
        let unrelated_entry = host
            .legacy_file_store_dir
            .as_ref()
            .unwrap()
            .join(format!("{}.enc", hex_encode(b"unrelated")));
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        host.files
            .lock()
            .unwrap()
            .insert(unrelated_entry.clone(), b"keep".to_vec());

        backend.delete("rotated").await.unwrap();

        {
            let files = host.files.lock().unwrap();
            assert!(!files.contains_key(&legacy_entry));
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

    /// A failed legacy unlink must leave a semantic deletion marker in the
    /// current store rather than unmasking the retired credential.
    #[tokio::test]
    async fn file_backend_delete_masks_legacy_copy_when_legacy_unlink_fails() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", "current").await.unwrap();
        let current_entry = backend.entry_path("rotated");
        let legacy_entry = host
            .legacy_file_store_dir
            .as_ref()
            .unwrap()
            .join(format!("{}.enc", hex_encode(b"rotated")));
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

        assert!(host.files.lock().unwrap().contains_key(&current_entry));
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

    /// Legacy deletion must publish its marker before inspecting a current
    /// path that the host cannot resolve, such as a self-referential symlink.
    #[tokio::test]
    async fn file_backend_delete_replaces_unresolvable_current_entry_before_legacy_cleanup() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend.entry_path("rotated");
        let legacy_entry = host
            .legacy_file_store_dir
            .as_ref()
            .unwrap()
            .join(format!("{}.enc", hex_encode(b"rotated")));
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry.clone(), b"retired".to_vec());
        host.deny_exists
            .lock()
            .unwrap()
            .insert(current_entry.clone());

        backend.delete("rotated").await.unwrap();

        assert_eq!(
            host.files.lock().unwrap().get(&current_entry),
            Some(&DELETED_ENTRY_MARKER.to_vec())
        );
        assert!(!host.files.lock().unwrap().contains_key(&legacy_entry));
    }

    /// Deletion requires directory authority, not permission to read the
    /// encrypted payload that is about to be unlinked.
    #[tokio::test]
    async fn file_backend_delete_removes_unreadable_current_entry() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", "current").await.unwrap();
        let current_entry = backend.entry_path("rotated");
        host.deny_read.lock().unwrap().insert(current_entry.clone());

        backend.delete("rotated").await.unwrap();

        assert!(!host.files.lock().unwrap().contains_key(&current_entry));
    }

    /// A retained marker is absence, not another credential to delete.
    #[tokio::test]
    async fn file_backend_repeated_delete_after_legacy_cleanup_returns_not_found() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        let legacy_entry = host
            .legacy_file_store_dir
            .as_ref()
            .unwrap()
            .join(format!("{}.enc", hex_encode(b"rotated")));
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry, b"retired".to_vec());

        backend.delete("rotated").await.unwrap();
        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
    }

    /// An explicitly scoped host may encounter a marker left by a default
    /// client. Deleting that marker must not reopen legacy fallback later.
    #[tokio::test]
    async fn file_backend_without_legacy_store_preserves_deletion_marker() {
        let host = make_test_host();
        let backend = FileBackend::new(host.clone());
        let current_entry = backend.entry_path("rotated");
        host.files
            .lock()
            .unwrap()
            .insert(current_entry.clone(), DELETED_ENTRY_MARKER.to_vec());

        assert!(matches!(
            backend.delete("rotated").await,
            Err(VaultError::SecretNotFound { .. })
        ));
        assert_eq!(
            host.files.lock().unwrap().get(&current_entry),
            Some(&DELETED_ENTRY_MARKER.to_vec())
        );
    }

    /// Canonical directory aliases share one entry. Deletion must unlink it
    /// once so a replacement stored after that unlink remains authoritative.
    #[tokio::test]
    async fn file_backend_alias_delete_preserves_concurrent_replacement() {
        let host = make_test_host_with_legacy_store();
        let backend = FileBackend::new(host.clone());
        backend.store("rotated", "current").await.unwrap();
        let current_dir = backend.storage_dir();
        let legacy_dir = host.legacy_file_store_dir.as_ref().unwrap().clone();
        let canonical_dir = PathBuf::from("/canonical/shared-file-store");
        host.canonical_paths
            .lock()
            .unwrap()
            .insert(current_dir, canonical_dir.clone());
        host.canonical_paths
            .lock()
            .unwrap()
            .insert(legacy_dir.clone(), canonical_dir);

        let current_entry = backend.entry_path("rotated");
        let legacy_entry = legacy_dir.join(format!("{}.enc", hex_encode(b"rotated")));
        host.files
            .lock()
            .unwrap()
            .insert(legacy_entry, b"same aliased entry".to_vec());
        let key = backend.get_or_create_key().await.unwrap();
        let replacement = encrypt_gcm(&key, "replacement").unwrap().into_bytes();
        host.replacement_after_delete
            .lock()
            .unwrap()
            .insert(current_entry, replacement);

        backend.delete("rotated").await.unwrap();

        assert_eq!(*host.rename_count.lock().unwrap(), 0);
        assert_eq!(backend.retrieve("rotated").await.unwrap(), "replacement");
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

    // -----------------------------------------------------------------
    // SigningBackend (issue #289)
    // -----------------------------------------------------------------

    /// AC1/AC2: `sign_with_key` on `FileBackend` produces a signature
    /// verifiable against the enrolled key's public half, and the private
    /// key never surfaces through `SecretBackend::retrieve` for the same id
    /// — the signing namespace is entirely separate from the secret store.
    #[tokio::test]
    async fn file_backend_sign_with_key_verifies_and_never_leaks_through_retrieve() {
        let host = make_test_host();
        let backend = FileBackend::new(host);

        backend
            .generate_signing_key("release-key", crate::types::SigningAlgorithm::EdDsa)
            .await
            .unwrap();

        let public_key = backend.get_public_key("release-key").await.unwrap();
        let message = b"vaultkeeper release artifact";
        let signature = backend.sign_with_key("release-key", message).await.unwrap();

        let verifying_key =
            crate::signing::ed25519::parse_public_key_pem(&public_key.public_key_pem).unwrap();
        assert!(crate::signing::ed25519::verify(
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
