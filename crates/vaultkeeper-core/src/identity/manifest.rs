//! Trust manifest management — query executable approvals and publish updates
//! under the writer lock for the directory being changed.

use super::types::{TrustManifest, TrustManifestEntry};
use crate::backend::HostPlatform;
use crate::errors::VaultError;
use crate::types::TrustTier;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The manifest and its lock live beside one another in the config directory.
const MANIFEST_FILENAME: &str = "trust-manifest.json";
const LOCK_FILENAME: &str = "trust-manifest.json.lock";

/// On-disk representation of the trust manifest.
#[derive(Debug, Serialize, Deserialize)]
struct RawManifest {
    version: u32,
    entries: HashMap<String, RawEntry>,
}

/// On-disk representation of a single manifest entry.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEntry {
    hashes: Vec<String>,
    trust_tier: u8,
}

/// Load the trust manifest from the config directory.
/// Returns an empty manifest if the file does not exist.
pub async fn load_manifest(host: &dyn HostPlatform) -> Result<TrustManifest, VaultError> {
    read_manifest(host, &host.config_dir().join(MANIFEST_FILENAME)).await
}

/// Read from the supplied location so a writer can use the path selected by its lock.
async fn read_manifest(
    host: &dyn HostPlatform,
    manifest_path: &Path,
) -> Result<TrustManifest, VaultError> {
    if !host.file_exists(manifest_path).await? {
        return Ok(HashMap::new());
    }

    let content = host.read_file(manifest_path).await?;
    let json = String::from_utf8(content)
        .map_err(|e| VaultError::Other(format!("Invalid UTF-8 in trust manifest: {e}")))?;

    let raw: RawManifest = serde_json::from_str(&json)
        .map_err(|e| VaultError::Other(format!("Failed to parse trust manifest: {e}")))?;

    let mut manifest = HashMap::new();
    for (namespace, entry) in raw.entries {
        let tier = match entry.trust_tier {
            1 => TrustTier::Sigstore,
            2 => TrustTier::Tofu,
            _ => TrustTier::Dev,
        };
        manifest.insert(
            namespace,
            TrustManifestEntry {
                hashes: entry.hashes,
                trust_tier: tier,
            },
        );
    }

    Ok(manifest)
}

/// Merge a batch of explicit approvals into the current trust manifest under its writer lock.
///
/// For existing namespaces, keep the stored tier and append only hashes that are
/// new, in input order. New namespaces take the supplied tier. Omitted entries
/// and hashes have no effect. First-use verification uses a separate commit
/// path that checks for conflicts under the lock.
pub async fn save_manifest(
    host: &dyn HostPlatform,
    approvals: &TrustManifest,
) -> Result<(), VaultError> {
    let mut locked = LockedManifest::acquire(host).await?;
    let mut current = locked.load().await?;
    for (namespace, incoming) in approvals {
        let entry = current
            .entry(namespace.clone())
            .or_insert_with(|| TrustManifestEntry {
                hashes: Vec::new(),
                trust_tier: incoming.trust_tier,
            });
        for hash in &incoming.hashes {
            if !entry.hashes.contains(hash) {
                entry.hashes.push(hash.clone());
            }
        }
    }
    locked.publish(&current).await
}

/// Record an explicit approval while preserving previously approved hashes.
pub async fn approve_manifest_hash(
    host: &dyn HostPlatform,
    namespace: &str,
    hash: &str,
) -> Result<(), VaultError> {
    let mut locked = LockedManifest::acquire(host).await?;
    let manifest = locked.load().await?;
    locked
        .publish(&add_trusted_hash(&manifest, namespace, hash))
        .await
}

/// Couples manifest I/O to the directory reserved by the host's lock, even
/// when the configured path is a symlink that can be retargeted.
pub(super) struct LockedManifest<'a> {
    host: &'a dyn HostPlatform,
    path: PathBuf,
    _guard: Box<dyn Send>,
}

impl<'a> LockedManifest<'a> {
    /// Capture the directory selected by the host while acquiring the lock.
    pub(super) async fn acquire(host: &'a dyn HostPlatform) -> Result<Self, VaultError> {
        let lock_path = host.config_dir().join(LOCK_FILENAME);
        let (directory, guard) = host
            .lock_trust_manifest(&lock_path, &uuid::Uuid::new_v4().to_string())
            .await?;
        Ok(Self {
            host,
            path: directory.join(MANIFEST_FILENAME),
            _guard: guard,
        })
    }

    /// Read the latest manifest under the lock before making an approval decision.
    pub(super) async fn load(&mut self) -> Result<TrustManifest, VaultError> {
        read_manifest(self.host, &self.path).await
    }

    /// Publish into the same directory as the lock and the current manifest.
    pub(super) async fn publish(self, manifest: &TrustManifest) -> Result<(), VaultError> {
        publish_manifest(self.host, &self.path, manifest).await
    }
}

/// Stage and atomically replace the manifest beside its lock.
async fn publish_manifest(
    host: &dyn HostPlatform,
    manifest_path: &Path,
    manifest: &TrustManifest,
) -> Result<(), VaultError> {
    let mut entries = HashMap::new();
    for (namespace, entry) in manifest {
        entries.insert(
            namespace.clone(),
            RawEntry {
                hashes: entry.hashes.clone(),
                trust_tier: entry.trust_tier as u8,
            },
        );
    }

    let raw = RawManifest {
        version: 1,
        entries,
    };

    let json = serde_json::to_string_pretty(&raw)
        .map_err(|e| VaultError::Other(format!("Failed to serialize trust manifest: {e}")))?;

    let temporary_path = manifest_path.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
    let result = async {
        host.write_file(&temporary_path, json.as_bytes(), 0o600)
            .await?;
        host.rename_file(&temporary_path, manifest_path).await
    }
    .await;
    if result.is_err() {
        let _ = host.delete_file(&temporary_path).await;
    }
    result
}

/// Return a new manifest with `hash` added under `namespace`.
/// If the namespace does not exist, it is created with tier 3 (Dev/Unverified).
/// The trust tier of an existing entry is not changed.
pub fn add_trusted_hash(manifest: &TrustManifest, namespace: &str, hash: &str) -> TrustManifest {
    let mut next = manifest.clone();
    let entry = next
        .entry(namespace.to_string())
        .or_insert_with(|| TrustManifestEntry {
            hashes: Vec::new(),
            trust_tier: TrustTier::Dev,
        });
    if !entry.hashes.iter().any(|h| h == hash) {
        entry.hashes.push(hash.to_string());
    }
    next
}

/// Return `true` if `hash` is in the approved list for `namespace`.
pub fn is_trusted(manifest: &TrustManifest, namespace: &str, hash: &str) -> bool {
    manifest
        .get(namespace)
        .is_some_and(|entry| entry.hashes.iter().any(|h| h == hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_manifest() -> TrustManifest {
        HashMap::new()
    }

    #[test]
    fn is_trusted_returns_false_for_empty_manifest() {
        assert!(!is_trusted(&empty_manifest(), "app", "abc123"));
    }

    #[test]
    fn add_trusted_hash_creates_new_namespace() {
        let m = add_trusted_hash(&empty_manifest(), "app", "hash1");
        assert!(is_trusted(&m, "app", "hash1"));
        assert!(!is_trusted(&m, "app", "hash2"));
    }

    #[test]
    fn add_trusted_hash_appends_to_existing() {
        let m = add_trusted_hash(&empty_manifest(), "app", "hash1");
        let m = add_trusted_hash(&m, "app", "hash2");
        assert!(is_trusted(&m, "app", "hash1"));
        assert!(is_trusted(&m, "app", "hash2"));
    }

    #[test]
    fn add_trusted_hash_deduplicates() {
        let m = add_trusted_hash(&empty_manifest(), "app", "hash1");
        let m = add_trusted_hash(&m, "app", "hash1");
        assert_eq!(m["app"].hashes.len(), 1);
    }

    #[test]
    fn add_trusted_hash_preserves_existing_tier() {
        let mut m = empty_manifest();
        m.insert(
            "app".to_string(),
            TrustManifestEntry {
                hashes: vec!["old".to_string()],
                trust_tier: TrustTier::Tofu,
            },
        );
        let m = add_trusted_hash(&m, "app", "new");
        assert_eq!(m["app"].trust_tier, TrustTier::Tofu);
    }

    #[test]
    fn new_namespace_gets_dev_tier() {
        let m = add_trusted_hash(&empty_manifest(), "new-app", "abc");
        assert_eq!(m["new-app"].trust_tier, TrustTier::Dev);
    }
}
