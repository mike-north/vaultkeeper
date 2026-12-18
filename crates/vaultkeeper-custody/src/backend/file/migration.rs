//! On-disk transaction and shared write lock for the configured file store.
//! The format crate owns entry authentication and conversion. This module
//! deals only with the names, ciphertext and transaction state on disk.

use super::{FileBackend, RecordBeforeWrite, SECRET_SUFFIX, hex_decode, hex_encode, signing_store};
use crate::errors::VaultError;
use crate::marker_lock::{LOCK_WAIT_BUDGET_MS, LockWait, acquire_lock_at, pause_before_retry};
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
/// Recoverable marker shared by both runtimes before either mutates the store.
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
        self.with_store_lock(&directory, false, self.migrate_entries(&directory, dry_run))
            .await
    }

    /// Ordinary operations queue under the same ownership as migration.
    pub(super) async fn with_file_writer<T>(
        &self,
        directory: &Path,
        operation: impl Future<Output = Result<T, VaultError>>,
    ) -> Result<T, VaultError> {
        self.with_store_lock(directory, true, operation).await
    }

    /// A long upgrade may outlive the marker lock's stale threshold. Hold
    /// the process-lifetime guard through rollback and backup retirement.
    async fn with_store_lock<T>(
        &self,
        directory: &Path,
        wait: bool,
        operation: impl Future<Output = Result<T, VaultError>>,
    ) -> Result<T, VaultError> {
        let path = directory.join(MIGRATION_LOCK);
        let map_contention = |error| {
            if !wait && super::has_fs_code(&error, "EEXIST") {
                busy(&path)
            } else {
                error
            }
        };
        let mut setup_wait = LockWait::start(LOCK_WAIT_BUDGET_MS);
        let process = loop {
            match self.host.lock_file_store(directory, wait).await {
                Ok(process) => break process,
                Err(error)
                    if wait
                        && matches!(&error, VaultError::Filesystem { path, code: Some(code), .. } if path == &directory.display().to_string() && code == "EEXIST")
                        && !setup_wait.exhausted() =>
                {
                    pause_before_retry(setup_wait.attempts).await;
                    setup_wait.record_attempt();
                }
                Err(error) => return Err(map_contention(error)),
            }
        };
        if !wait && process.is_none() {
            return Err(VaultError::LockingNotSupported {
                message: "File store migration requires a process-lifetime store lock".into(),
            });
        }
        let budget = if wait {
            LockWait::start(LOCK_WAIT_BUDGET_MS)
        } else {
            LockWait::start(0)
        };
        let guard = acquire_lock_at(self.host.as_ref(), path.clone(), budget, process.is_some())
            .await
            .map_err(map_contention)?;
        let result = operation.await;
        let released = guard.release().await;
        let process_released = if let Some(process) = process {
            process.release().await
        } else {
            Ok(())
        };
        let value = result?;
        released?;
        process_released?;
        Ok(value)
    }

    /// Locate only this ID's recovery copies before deleting the live entry.
    pub(super) async fn backups_for_deletion(
        &self,
        directory: &Path,
        id: &str,
        retire_stages: bool,
    ) -> Result<Vec<PathBuf>, VaultError> {
        let backup = directory.join(BACKUP_DIR);
        let names = self.backup_names(directory, retire_stages).await?;
        if retire_stages
            && names
                .iter()
                .any(|name| entry_id(&name.to_ascii_lowercase()).is_none())
        {
            return Err(migration_error(format!(
                "Unrecognized migration backup in {}",
                backup.display()
            )));
        }
        Ok(names
            .into_iter()
            .filter(|name| entry_id(&name.to_ascii_lowercase()).as_deref() == Some(id))
            .map(|name| backup.join(name))
            .collect())
    }

    /// Enumerate every recovery file, including those left by previous runs.
    async fn backup_names(
        &self,
        directory: &Path,
        retire_stages: bool,
    ) -> Result<Vec<String>, VaultError> {
        let path = directory.join(BACKUP_DIR);
        let result = async {
            self.ensure_unaliased(&path).await?;
            self.host.list_dir(&path).await
        }
        .await;
        let names = match result {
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
        }?;
        let mut records = Vec::new();
        for name in names {
            if publication_metadata(&name) {
                continue;
            }
            if is_backup_stage(&name) {
                if retire_stages {
                    self.remove_backup_stage(&path.join(name)).await?;
                }
            } else {
                records.push(name);
            }
        }
        Ok(records)
    }

    /// The private stage contains no unique recovery data. Before a backup
    /// is published the primary still holds the original, and after a link
    /// publication the backup has another name for the same inode.
    async fn remove_backup_stage(&self, path: &Path) -> Result<(), VaultError> {
        match self.host.read_regular_file_snapshot(path, 0, false).await {
            Ok(_) => self.unlink_backup_file(path).await,
            Err(error)
                if super::has_fs_code(&error, "EFBIG") || super::has_fs_code(&error, "EMLINK") =>
            {
                self.unlink_backup_file(path).await
            }
            Err(error) if super::has_fs_code(&error, "ELOOP") => {
                self.ensure_unaliased(path).await?;
                for name in self.host.list_dir(path).await? {
                    if name != "c" {
                        return Err(migration_error(format!(
                            "Invalid migration stage at {}",
                            path.display()
                        )));
                    }
                    // No read is needed. The directory is unaliased and the
                    // unlink removes the stage's own directory entry.
                    self.unlink_backup_file(&path.join(name)).await?;
                }
                Ok(())
            }
            Err(error) => Err(error),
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
                if name.to_ascii_lowercase().ends_with(".enc")
                    || name.to_ascii_lowercase().ends_with(".sec")
                {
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
        let backup_names = self.backup_names(directory, !dry_run).await?;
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
            // A store with no secrets is migrated too, so mark it: an older
            // entry restored later must not be adopted under its filename.
            if !marked && !dry_run {
                self.publish_file(&marker, FORMAT_MARKER_CONTENT).await?;
            }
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
                let expected = match &original.recovery {
                    Some(Recovery { previous: None }) => {
                        if !self
                            .host
                            .publish_recovered_entry(&original.path, content, &backup)
                            .await?
                        {
                            return Err(changed(&original.path));
                        }
                        written.push(index);
                        continue;
                    }
                    Some(Recovery {
                        previous: Some(bytes),
                    }) => RecordBeforeWrite::Exact(bytes),
                    None if content != original.bytes => RecordBeforeWrite::Exact(&original.bytes),
                    None => continue,
                };
                self.publish_with_stage(&original.path, content, Some(&backup), expected)
                    .await?;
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
                    .publish_with_stage(
                        &original.path,
                        &original.bytes,
                        Some(&backup),
                        RecordBeforeWrite::Exact(upgraded.entries[index].envelope.as_bytes()),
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
        for name in self.backup_names(directory, true).await? {
            self.remove_migration_backup(&backup.join(name)).await?;
        }
        Ok(report)
    }

    /// Report cleanup failure before a mutation claims the old copy is gone.
    /// A copy with another name would outlive the unlink, so it is refused
    /// like a multiply linked entry.
    pub(super) async fn remove_migration_backup(&self, path: &Path) -> Result<(), VaultError> {
        self.check_record_links(path).await?;
        self.unlink_backup_file(path).await
    }

    /// Stages are linked to their published backup by design.
    async fn unlink_backup_file(&self, path: &Path) -> Result<(), VaultError> {
        self.host.delete_file(path).await.map_err(|error| {
            migration_error(format!(
                "Could not remove migration backup {}: {error}",
                path.display()
            ))
        })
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

/// Base64url names have no path separators and cannot name an entry.
fn stage_token(name: &str, length: usize) -> bool {
    name.len() == length
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Lock owner directories in the backup namespace contain metadata only.
fn publication_metadata(name: &str) -> bool {
    name == ".vkl"
        || name
            .strip_prefix(".vkt-")
            .is_some_and(|token| stage_token(token, 6))
}

/// Match private stages written by the native and Node publishers. These
/// names are reserved only in the migration-owned backup directory.
fn is_backup_stage(name: &str) -> bool {
    stage_token(name, 2)
        || stage_token(name, 4)
        || ((1..=32).contains(&name.len()) && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
        || name
            .strip_prefix(".vk-")
            .is_some_and(|token| stage_token(token, 12))
        || name
            .strip_prefix(".v")
            .is_some_and(|token| stage_token(token, 2))
        || name.strip_prefix('.').is_some_and(|token| {
            [1, 2, 12].iter().any(|length| stage_token(token, *length))
                || token.strip_suffix(".t").is_some_and(|hex| {
                    hex.len() == 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        })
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
