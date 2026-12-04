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
use crate::util::persistent_key::{
    Publication, SealedRecords, open_key_for_write_unless_sealed, read_key,
};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64ct::{Base64, Encoding};
use std::fmt::Write;
use std::path::PathBuf;
use std::sync::Arc;

const KEY_FILE: &str = ".key";
/// Shared candidate used to select one replacement for malformed key material.
const KEY_REPAIR_FILE: &str = ".k.r";
/// Where the TypeScript `FileBackend` seals signing identities under `.key`.
const TS_SIGNING_DIR: &str = "signing-keys";
const GCM_IV_BYTES: usize = 12;
#[cfg(test)]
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

    async fn ensure_storage_dir(&self) -> Result<(), VaultError> {
        let sentinel = self.storage_dir().join(".keep");
        if !self.host.file_exists(&sentinel).await.unwrap_or(false) {
            // Write a sentinel file, which forces the host to create parent dirs.
            self.host.write_file(&sentinel, b"", 0o600).await?;
        }
        Ok(())
    }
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
        let storage_dir = self.storage_dir();
        let key_path = storage_dir.join(KEY_FILE);
        let repair_path = storage_dir.join(KEY_REPAIR_FILE);
        // The TypeScript library seals its signing identities under this same
        // master key, in `signing-keys/` beside the secret entries.
        let ts_signing_dir = storage_dir.join(TS_SIGNING_DIR);
        let key = open_key_for_write_unless_sealed(
            self.host.as_ref(),
            &key_path,
            &repair_path,
            Publication::Ordinary,
            SealedRecords {
                files: &[],
                dirs: &[&storage_dir, &ts_signing_dir],
            },
        )
        .await?;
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

        // A stored entry is always `iv:authTag:ciphertext` UTF-8 text (see
        // module docs); invalid UTF-8 means the on-disk entry is corrupted,
        // the same class of failure as a bad auth tag below — type it the
        // same way rather than as a generic `Other`.
        let encoded = String::from_utf8(data).map_err(|e| VaultError::Decryption {
            message: format!("Encrypted file is not valid UTF-8: {e}"),
            path: entry_path.display().to_string(),
        })?;

        let key = read_key(self.host.as_ref(), &self.storage_dir().join(KEY_FILE)).await?;
        decrypt_gcm(&key, &encoded).map_err(|e| VaultError::Decryption {
            message: format!("Failed to decrypt secret: {e}"),
            path: entry_path.display().to_string(),
        })
    }

    async fn delete(&self, id: &str) -> Result<(), VaultError> {
        let entry_path = self.entry_path(id);
        match self.host.file_exists(&entry_path).await {
            Ok(true) => self.host.delete_file(&entry_path).await,
            Ok(false) => Err(VaultError::SecretNotFound {
                message: format!("Secret not found in file store: {id}"),
            }),
            Err(e) => Err(e),
        }
    }

    async fn exists(&self, id: &str) -> Result<bool, VaultError> {
        let entry_path = self.entry_path(id);
        self.host.file_exists(&entry_path).await
    }
}

/// Signing keys are a distinct resource from secrets (see [`SigningBackend`]'s
/// docs): each ML-DSA-87 private key is sealed as its own AES-256-GCM envelope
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
                names.push(name);
            }
        }
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::persistent_key::open_key_for_write;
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
        first_use: Option<tokio::sync::Barrier>,
        config_dir: PathBuf,
        deny_read: Mutex<HashSet<PathBuf>>,
        deny_delete: Mutex<HashSet<PathBuf>>,
        deny_exists: Mutex<HashSet<PathBuf>>,
        deny_list: Mutex<HashSet<PathBuf>>,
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
            let exists = self.files.lock().unwrap().contains_key(path);
            if !exists
                && path.file_name().is_some_and(|name| name == KEY_FILE)
                && let Some(gate) = &self.first_use
            {
                gate.wait().await;
            }
            Ok(exists)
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
            Platform::Linux
        }
        fn config_dir(&self) -> &Path {
            &self.config_dir
        }
    }

    fn make_test_host() -> Arc<TestHost> {
        Arc::new(test_host(None))
    }

    fn test_host(first_use: Option<tokio::sync::Barrier>) -> TestHost {
        TestHost {
            first_use,
            files: Mutex::new(HashMap::new()),
            config_dir: PathBuf::from("/test/config"),
            deny_read: Mutex::new(HashSet::new()),
            deny_delete: Mutex::new(HashSet::new()),
            deny_exists: Mutex::new(HashSet::new()),
            deny_list: Mutex::new(HashSet::new()),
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
        for record in ["existing.enc", "signing-keys/identity.pem.enc"] {
            let host = make_test_host();
            let backend = FileBackend::new(host.clone());
            host.files
                .lock()
                .unwrap()
                .insert(backend.storage_dir().join(record), b"sealed".to_vec());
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

        let err = open_key_for_write(
            backend.host.as_ref(),
            &key_path,
            None,
            Publication::Ordinary,
        )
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
