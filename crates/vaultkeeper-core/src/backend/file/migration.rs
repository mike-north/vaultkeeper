//! On-disk transaction and writer admission for the configured file store.
//! The format crate owns entry authentication and conversion. This module
//! deals only with the names, ciphertext and transaction state on disk.

use super::{FileBackend, SECRET_SUFFIX, hex_decode, hex_encode, random_bytes, signing_store};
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
/// This exclusive marker and the shared writer registrations are also used
/// by the TypeScript file backend. They contain no secret material.
const MIGRATION_LOCK: &str = ".vkm";
const WRITER_PREFIX: &str = ".w";
// The registration must fit even when the path budget only admits `.key`.
const WRITER_SUFFIX_LEN: usize = 2;

/// One physical record. Both established and secret-only files must be
/// checked even when ordinary reads prefer one of them for a given id.
struct Original {
    path: PathBuf,
    bytes: Vec<u8>,
}

impl FileBackend {
    /// Authenticate and upgrade the configured file store to the current entry format.
    ///
    /// With `dry_run`, authenticate and count eligible entries without writing
    /// to disk. An upgrade excludes file-store writers, backs up the entries
    /// it changes, replaces each one atomically, and authenticates the store
    /// again from disk. Publishing the format marker commits the upgrade.
    /// The former default store under the account home is outside this operation.
    ///
    /// # Errors
    /// Returns a key, filesystem, locking or authentication error. A failed
    /// upgrade attempts to restore every replaced entry and retains its backup.
    pub async fn migrate(&self, dry_run: bool) -> Result<MigrationReport, VaultError> {
        let directory = self.storage_layout().await?.directory;
        if !self.host.file_exists(&directory).await?
            && self.host.list_dir(&directory).await?.is_empty()
        {
            return Ok(MigrationReport {
                migrated: 0,
                already_current: 0,
            });
        }
        if dry_run {
            return self.migrate_entries(&directory, true).await;
        }
        if !self.host.supports_atomic_rename() {
            return Err(VaultError::LockingNotSupported {
                message: "File store migration requires atomic file replacement".into(),
            });
        }
        let lock = directory.join(MIGRATION_LOCK);
        self.host
            .try_create_lock_file(&lock, b"")
            .await
            .map_err(|error| {
                if super::has_fs_code(&error, "EEXIST") {
                    busy(&lock)
                } else {
                    error
                }
            })?;
        let result = async {
            if self
                .host
                .list_dir(&directory)
                .await?
                .iter()
                .any(|name| is_writer(name))
            {
                return Err(busy(&lock));
            }
            self.migrate_entries(&directory, false).await
        }
        .await;
        self.release_registration(&lock, result).await
    }

    /// Admit ordinary writers concurrently with one another. Register
    /// before checking for migration so either migration sees the writer or
    /// the writer sees migration. Markers are never reclaimed while in use.
    pub(super) async fn with_file_writer<T>(
        &self,
        directory: &Path,
        operation: impl Future<Output = Result<T, VaultError>>,
    ) -> Result<T, VaultError> {
        let lock = directory.join(MIGRATION_LOCK);
        for _ in 0..8 {
            let writer = directory.join(format!(
                "{WRITER_PREFIX}{}",
                hex_encode(&random_bytes::<1>()?)
            ));
            match self.host.try_create_lock_file(&writer, b"").await {
                Ok(()) => {
                    let result = async {
                        if self.host.file_exists(&lock).await? {
                            return Err(busy(&lock));
                        }
                        operation.await
                    }
                    .await;
                    return self.release_registration(&writer, result).await;
                }
                Err(error) if super::has_fs_code(&error, "EEXIST") => continue,
                Err(VaultError::Filesystem {
                    message,
                    path,
                    code,
                    ..
                }) => {
                    return Err(VaultError::Filesystem {
                        message,
                        path,
                        code,
                        permission: "write".into(),
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Err(busy(&lock))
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

    /// Read every candidate strictly. Only positive native signing ownership
    /// permits skipping an established name. A damaged secret must stop the
    /// upgrade even in a directory where listing cannot classify it.
    async fn migration_snapshot(
        &self,
        directory: &Path,
    ) -> Result<(Vault, Vec<Original>), VaultError> {
        let mut names = self.host.list_dir(directory).await?;
        names.sort_unstable();
        let mut entries = Vec::new();
        let mut originals = Vec::new();
        let signing_keys = if names.iter().any(|name| name.ends_with(SECRET_SUFFIX)) {
            signing_store::snapshot_wrapping_keys(self.host.as_ref()).await
        } else {
            Vec::new()
        };
        for name in names {
            let Some((stem, suffix)) = name.split_once('.') else {
                continue;
            };
            if !matches!(suffix, "enc" | "sec") {
                continue;
            }
            let Ok(id) = hex_decode(stem).and_then(|bytes| {
                String::from_utf8(bytes).map_err(|_| VaultError::Other("Invalid entry id".into()))
            }) else {
                continue;
            };
            if hex_encode(id.as_bytes()) != stem {
                continue;
            }
            let path = directory.join(&name);
            let bytes = self
                .host
                .read_regular_file_snapshot(&path, super::RECORD_MAX_BYTES, false)
                .await?;
            let envelope = std::str::from_utf8(&bytes)
                .map_err(|_| migration_error("Entry is not valid UTF-8"))?
                .to_owned();
            if name.ends_with(SECRET_SUFFIX)
                && signing_keys.iter().any(|key| {
                    matches!(
                        signing_store::authenticates_signing_seal(key, &envelope),
                        Ok(true)
                    )
                })
            {
                continue;
            }
            entries.push(VaultEntry { id, envelope });
            originals.push(Original { path, bytes });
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
        let (vault, originals) = self.migration_snapshot(directory).await?;
        let Some(first) = originals.first() else {
            return Ok(MigrationReport {
                migrated: 0,
                already_current: 0,
            });
        };
        let key_path = first.path.with_file_name(super::KEY_FILE);
        let encoded_key = super::Zeroizing::new(
            self.host
                .read_regular_file_snapshot(&key_path, super::KEY_FILE_MAX_BYTES, false)
                .await?,
        );
        let key = crate::util::key_unlock::decode_key_uncached(
            &self.host.key_unlock(),
            &encoded_key,
            &key_path.display().to_string(),
        )?;
        drop(encoded_key);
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
        if dry_run || marked {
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
            for &index in &stale {
                let original = &originals[index];
                self.publish_file_checked(
                    &original.path,
                    upgraded.entries[index].envelope.as_bytes(),
                    Some(&original.bytes),
                )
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
                    .publish_file(&original.path, &original.bytes)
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
        for index in stale {
            let name = originals[index].path.file_name().unwrap_or_default();
            let _ = self.host.delete_file(&backup.join(name)).await;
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
            return Err(migration_error(format!(
                "Entry changed during migration: {}",
                path.display()
            )));
        }
        Ok(bytes)
    }
}

/// Operator guidance for a migration marker or an active writer registration.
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

/// Match only reserved writer filenames, never an encrypted entry or backup.
fn is_writer(name: &str) -> bool {
    name.strip_prefix(WRITER_PREFIX).is_some_and(|suffix| {
        suffix.len() == WRITER_SUFFIX_LEN && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

/// Give format and consistency failures the same diagnostic prefix as WASM.
fn migration_error(error: impl std::fmt::Display) -> VaultError {
    VaultError::Other(format!("Migration failed: {error}"))
}
