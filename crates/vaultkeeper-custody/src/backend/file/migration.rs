//! On-disk transaction and shared write lock for the configured file store.
//! The format crate owns entry authentication and conversion. This module
//! deals only with the names, ciphertext and transaction state on disk.

use super::{FileBackend, SECRET_SUFFIX, hex_decode, hex_encode, signing_store};
use crate::errors::VaultError;
use std::path::{Path, PathBuf};
use vaultkeeper_store_format::{self as format, Vault, VaultEntry};

/// Counts the authenticated entries affected by [`FileBackend::migrate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Entries upgraded, or eligible for upgrade in a dry run.
    pub migrated: usize,
    /// Entries authenticated in the current format without being rewritten.
    pub already_current: usize,
}

/// Permanent record that unbound entries may no longer be admitted.
const FORMAT_MARKER: &str = ".format";
const FORMAT_MARKER_CONTENT: &[u8] = b"vaultkeeper-file-store:2\n";
/// Ciphertext originals, addressed by their original names. A retry may
/// reuse a backup only when the original bytes still agree.
const BACKUP_DIR: &str = ".backup-v1";
/// Both runtimes claim this empty file exclusively before mutating the store.
const MIGRATION_LOCK: &str = ".vkm";

/// One physical record. Both established and secret-only files must be
/// checked even when ordinary reads prefer one of them for a given id.
struct Original {
    path: PathBuf,
    bytes: Vec<u8>,
    /// An authenticated backup supplied the logical original. Preserve the
    /// actual destination state for the comparison immediately before replace.
    recovery: Option<Recovery>,
}

struct Recovery {
    previous: Option<Vec<u8>>,
}

impl FileBackend {
    /// Authenticate and upgrade the configured file store to the current entry format.
    ///
    /// With `dry_run`, authenticate and count eligible entries without changing
    /// records or backups. Both modes hold the store's write lock. Set `offline`
    /// only after stopping all writers from releases that ignore that lock.
    /// An upgrade excludes file-store writers, backs up the entries
    /// it changes, replaces each one atomically, and authenticates the store
    /// again from disk. Publishing the format marker commits the upgrade.
    /// The former default store under the account home is outside this operation.
    ///
    /// # Errors
    /// Returns a key, filesystem, locking or authentication error. A failed
    /// upgrade attempts to restore every replaced entry and retains its backup.
    pub async fn migrate(
        &self,
        dry_run: bool,
        offline: bool,
    ) -> Result<MigrationReport, VaultError> {
        if !offline {
            return Err(migration_error(
                "Stop all older writers and confirm offline access before migrating",
            ));
        }
        let directory = self.storage_layout().await?.directory;
        if !self.host.file_exists(&directory).await?
            && self.host.list_dir(&directory).await?.is_empty()
        {
            return Ok(MigrationReport {
                migrated: 0,
                already_current: 0,
            });
        }
        if !dry_run && !self.host.supports_atomic_rename() {
            return Err(VaultError::LockingNotSupported {
                message: "File store migration requires atomic file replacement".into(),
            });
        }
        self.with_file_writer(&directory, self.migrate_entries(&directory, dry_run))
            .await
    }

    /// Hold the same exclusive lock for store, delete, preview and upgrade.
    /// An interrupted process leaves the lock for offline operator recovery.
    pub(super) async fn with_file_writer<T>(
        &self,
        directory: &Path,
        operation: impl Future<Output = Result<T, VaultError>>,
    ) -> Result<T, VaultError> {
        let lock = directory.join(MIGRATION_LOCK);
        match self.host.try_create_lock_file(&lock, b"").await {
            Ok(()) => self.release_registration(&lock, operation.await).await,
            Err(error) if super::has_fs_code(&error, "EEXIST") => Err(busy(&lock)),
            Err(VaultError::Filesystem {
                message,
                path,
                code,
                ..
            }) => Err(VaultError::Filesystem {
                message,
                path,
                code,
                permission: "write".into(),
            }),
            Err(error) => Err(error),
        }
    }

    /// Surface cleanup failures without losing the cause of an operation that failed.
    async fn release_registration<T>(
        &self,
        path: &Path,
        result: Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        match self.host.delete_file(path).await {
            Ok(()) => result,
            Err(cleanup) => Err(VaultError::Other(format!(
                "{} could not release file store lock {}: {cleanup}",
                match result {
                    Ok(_) => "Operation finished but".to_string(),
                    Err(error) => format!("{error}; also"),
                },
                path.display()
            ))),
        }
    }

    /// Deletion cannot succeed while recovery ciphertext might still contain
    /// the requested secret. Migration owns the recovery namespace and must
    /// reconcile it under the same lock before deletion can continue.
    pub(super) async fn refuse_pending_backups(&self, directory: &Path) -> Result<(), VaultError> {
        if !self.backup_names(directory).await?.is_empty() {
            return Err(migration_error(
                "Pending migration backups. Run `vaultkeeper migrate --offline` before deleting",
            ));
        }
        Ok(())
    }

    /// Enumerate every recovery file, including those left by previous runs.
    async fn backup_names(&self, directory: &Path) -> Result<Vec<String>, VaultError> {
        let path = directory.join(BACKUP_DIR);
        let result = async {
            self.ensure_unaliased(&path).await?;
            self.host.list_dir(&path).await
        }
        .await;
        match result {
            // Some existing stores have room in the path budget for `.key`
            // but not for `.backup-v1`. A parent inventory can prove absence.
            Err(error) if super::has_fs_code(&error, "ENAMETOOLONG") => {
                let names = self.host.list_dir(directory).await?;
                if names
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(BACKUP_DIR))
                {
                    return Err(error);
                }
                Ok(Vec::new())
            }
            result => result,
        }
    }

    /// Use the existing key without promoting or caching any replacement.
    async fn migration_key(
        &self,
        directory: &Path,
    ) -> Result<super::Zeroizing<Vec<u8>>, VaultError> {
        let key_path = directory.join(super::KEY_FILE);
        let encoded = super::Zeroizing::new(
            self.host
                .read_regular_file_snapshot(&key_path, super::KEY_FILE_MAX_BYTES, false)
                .await?,
        );
        crate::util::key_unlock::decode_key_uncached(
            &self.host.key_unlock(),
            &encoded,
            &key_path.display().to_string(),
        )
    }

    /// Read every candidate strictly. Only positive native signing ownership
    /// permits skipping an established name. A damaged secret must stop the
    /// upgrade even in a directory where listing cannot classify it.
    async fn migration_snapshot(
        &self,
        directory: &Path,
        backup_names: &[String],
        recovery_key: Option<&[u8]>,
        marked: bool,
    ) -> Result<(Vault, Vec<Original>), VaultError> {
        let mut names = self.host.list_dir(directory).await?;
        let listed = names.clone();
        let backup_dir = directory.join(BACKUP_DIR);
        for name in backup_names {
            if entry_id(name).is_none() {
                return Err(migration_error(format!(
                    "Unrecognized migration backup at {}",
                    backup_dir.join(name).display()
                )));
            }
        }
        names.extend_from_slice(backup_names);
        names.sort_unstable();
        names.dedup();
        let mut entries = Vec::new();
        let mut originals = Vec::new();
        let signing_keys = if names.iter().any(|name| name.ends_with(SECRET_SUFFIX)) {
            signing_store::snapshot_wrapping_keys(self.host.as_ref()).await
        } else {
            Vec::new()
        };
        for name in names {
            let Some(id) = entry_id(&name) else {
                if name.ends_with(".enc") || name.ends_with(".sec") {
                    return Err(migration_error(format!(
                        "Unrecognized file store entry: {name}"
                    )));
                }
                continue;
            };
            let path = directory.join(&name);
            let primary = self.read_if_present(&path).await?;
            if primary.is_none() && listed.contains(&name) {
                return Err(migration_error(format!(
                    "Entry disappeared at {}",
                    path.display()
                )));
            }
            let backup = if backup_names.contains(&name) {
                Some(
                    self.host
                        .read_regular_file_snapshot(
                            &backup_dir.join(&name),
                            super::RECORD_MAX_BYTES,
                            false,
                        )
                        .await?,
                )
            } else {
                None
            };
            if name.ends_with(SECRET_SUFFIX)
                && primary
                    .as_deref()
                    .and_then(|data| std::str::from_utf8(data).ok())
                    .is_some_and(|envelope| {
                        signing_keys.iter().any(|key| {
                            matches!(
                                signing_store::authenticates_signing_seal(key, envelope),
                                Ok(true)
                            )
                        })
                    })
            {
                if backup.is_some() {
                    return Err(migration_error(format!(
                        "Migration backup conflicts with a signing identity at {}",
                        path.display()
                    )));
                }
                continue;
            }
            let mut recovery = None;
            let bytes = match (recovery_key, backup) {
                (Some(key), Some(backup))
                    if !primary
                        .as_deref()
                        .map(|bytes| authenticates(key, &id, bytes, marked))
                        .transpose()?
                        .unwrap_or(false) =>
                {
                    if !authenticates(key, &id, &backup, marked)? {
                        return Err(migration_error(format!(
                            "Cannot authenticate recovery backup at {}",
                            backup_dir.join(&name).display()
                        )));
                    }
                    recovery = Some(Recovery { previous: primary });
                    backup
                }
                _ => primary.ok_or_else(|| {
                    migration_error(format!("Entry disappeared at {}", path.display()))
                })?,
            };
            let envelope = std::str::from_utf8(&bytes)
                .map_err(|_| migration_error("Entry is not valid UTF-8"))?
                .to_owned();
            entries.push(VaultEntry { id, envelope });
            originals.push(Original {
                path,
                bytes,
                recovery,
            });
        }
        Ok((
            Vault {
                version: 1,
                entries,
            },
            originals,
        ))
    }

    /// Authenticate the snapshot before any backup or publication. The pure
    /// migrator preserves byte-identical current envelopes, so differences
    /// identify exactly the records that require replacement.
    async fn migrate_entries(
        &self,
        directory: &Path,
        dry_run: bool,
    ) -> Result<MigrationReport, VaultError> {
        let marker = directory.join(FORMAT_MARKER);
        let marker_bytes = if self.host.file_exists(&marker).await? {
            Some(
                self.host
                    .read_regular_file_snapshot(&marker, super::RECORD_MAX_BYTES, false)
                    .await?,
            )
        } else {
            None
        };
        let marked = match marker_bytes {
            None => false,
            Some(bytes) if bytes == FORMAT_MARKER_CONTENT => true,
            Some(_) => return Err(migration_error("Invalid file store format marker")),
        };
        let backup_names = self.backup_names(directory).await?;
        let recovery_key = if backup_names.is_empty() {
            None
        } else {
            Some(self.migration_key(directory).await?)
        };
        let (vault, originals) = self
            .migration_snapshot(
                directory,
                &backup_names,
                recovery_key.as_ref().map(|key| key.as_slice()),
                marked,
            )
            .await?;
        if originals.is_empty() {
            return Ok(MigrationReport {
                migrated: 0,
                already_current: 0,
            });
        }
        let key = match recovery_key {
            Some(key) => key,
            None => self.migration_key(directory).await?,
        };
        if marked {
            format::require_current_entries(&vault).map_err(migration_error)?;
        }
        let encoded = serde_json::to_string(&vault).map_err(migration_error)?;
        let upgraded = format::migrate(&key, &encoded, &mut |buf| getrandom::fill(buf).is_ok())
            .map_err(migration_error)?;
        let upgraded: Vault = serde_json::from_str(&upgraded).map_err(migration_error)?;
        let stale: Vec<_> = vault
            .entries
            .iter()
            .zip(&upgraded.entries)
            .enumerate()
            .filter_map(|(index, (before, after))| (before != after).then_some(index))
            .collect();
        let report = MigrationReport {
            migrated: stale.len(),
            already_current: originals.len() - stale.len(),
        };
        if dry_run {
            return Ok(report);
        }

        let backup = directory.join(BACKUP_DIR);
        if !stale.is_empty() {
            self.ensure_unaliased(&backup).await?;
            for &index in &stale {
                let original = &originals[index];
                let target = backup.join(original.path.file_name().unwrap_or_default());
                let created = self
                    .host
                    .write_file_if_absent(&target, &original.bytes, 0o600)
                    .await?;
                if !created
                    && self.read_if_present(&target).await?.as_deref() != Some(&original.bytes)
                {
                    return Err(migration_error(format!(
                        "Conflicting backup at {}",
                        target.display()
                    )));
                }
            }
        }

        let mut written = Vec::new();
        let result = async {
            for (index, (original, entry)) in originals.iter().zip(&upgraded.entries).enumerate() {
                let content = entry.envelope.as_bytes();
                match &original.recovery {
                    Some(Recovery { previous: None }) => {
                        if !self
                            .host
                            .write_file_if_absent(&original.path, content, 0o600)
                            .await?
                        {
                            return Err(changed(&original.path));
                        }
                    }
                    Some(Recovery {
                        previous: Some(bytes),
                    }) => {
                        self.publish_file_checked(&original.path, content, Some(bytes))
                            .await?;
                    }
                    None if content != original.bytes => {
                        self.publish_file_checked(&original.path, content, Some(&original.bytes))
                            .await?;
                    }
                    None => continue,
                }
                written.push(index);
            }
            for (original, entry) in originals.iter().zip(&upgraded.entries) {
                let bytes = self
                    .require_ciphertext(&original.path, entry.envelope.as_bytes())
                    .await?;
                let envelope = std::str::from_utf8(&bytes).map_err(migration_error)?;
                format::verify_entry(&key, &entry.id, envelope).map_err(migration_error)?;
            }
            if marked {
                return Ok(());
            }
            if self.host.file_exists(&marker).await? {
                return Err(migration_error(
                    "File store format marker appeared during migration",
                ));
            }
            self.publish_file(&marker, FORMAT_MARKER_CONTENT).await
        }
        .await;
        if let Err(error) = result {
            let mut unrestored = 0;
            for index in written {
                let original = &originals[index];
                if self
                    .publish_file_checked(
                        &original.path,
                        &original.bytes,
                        Some(upgraded.entries[index].envelope.as_bytes()),
                    )
                    .await
                    .is_err()
                {
                    unrestored += 1;
                }
            }
            return if unrestored == 0 {
                Err(error)
            } else {
                Err(migration_error(format!(
                    "{error}. Could not restore {unrestored} entries. Originals are in {}",
                    backup.display()
                )))
            };
        }
        // Cleanup follows the commit point. A failed unlink leaves a valid
        // marked store and a backup that the next invocation must retire.
        for name in self.backup_names(directory).await? {
            let path = backup.join(name);
            self.host.delete_file(&path).await.map_err(|error| {
                migration_error(format!(
                    "Could not remove migration backup {}: {error}",
                    path.display()
                ))
            })?;
        }
        Ok(report)
    }

    /// Compare through the same no-follow, single-link read used by migration.
    pub(super) async fn require_ciphertext(
        &self,
        path: &Path,
        expected: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let bytes = self
            .host
            .read_regular_file(path, super::RECORD_MAX_BYTES)
            .await?;
        if bytes != expected {
            return Err(changed(path));
        }
        Ok(bytes)
    }
}

/// Operator guidance for an occupied store write lock.
fn busy(path: &Path) -> VaultError {
    VaultError::Filesystem {
        message:
            "File store is busy. Retry when store, delete and migrate operations have finished"
                .into(),
        path: path.display().to_string(),
        permission: "lock".into(),
        code: Some("EEXIST".into()),
    }
}

/// Backups inherit their canonical record name, including its namespace.
fn entry_id(name: &str) -> Option<String> {
    let (stem, suffix) = name.split_once('.')?;
    if !matches!(suffix, "enc" | "sec") {
        return None;
    }
    let id = String::from_utf8(hex_decode(stem).ok()?).ok()?;
    (hex_encode(id.as_bytes()) == stem).then_some(id)
}

/// Recovery admits unbound backup ciphertext only before a store is marked.
fn authenticates(key: &[u8], id: &str, data: &[u8], marked: bool) -> Result<bool, VaultError> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(false);
    };
    format::authenticates_for_recovery(key, id, text, marked).map_err(migration_error)
}

fn changed(path: &Path) -> VaultError {
    migration_error(format!(
        "Entry changed during migration: {}",
        path.display()
    ))
}

/// Give format and consistency failures the same diagnostic prefix as WASM.
fn migration_error(error: impl std::fmt::Display) -> VaultError {
    VaultError::Other(format!("Migration failed: {error}"))
}
