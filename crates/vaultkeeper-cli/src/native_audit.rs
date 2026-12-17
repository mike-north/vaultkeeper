//! A local append sink for native keeper uses. An acknowledgement means a
//! complete record has been appended and synced before the keeper can proceed.
use std::path::{Path, PathBuf};
use vaultkeeper_core::VaultError;
use vaultkeeper_keeper::{AuditRecord, AuditSink};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::open_private_append;

/// Each line stands alone, so readers can inspect records without a database
/// or a migration of older records when a field is added.
const AUDIT_FILE: &str = "keeper-audit.jsonl";

/// Holds the audit path shared by both native launch modes. Planning never
/// calls the sink and needs no write access to the file.
pub(crate) struct NativeAudit {
    path: PathBuf,
}

impl NativeAudit {
    pub(crate) fn new(config_dir: &Path) -> Self {
        Self {
            path: config_dir.join(AUDIT_FILE),
        }
    }
}

#[async_trait::async_trait]
impl AuditSink for NativeAudit {
    async fn record(&self, record: &AuditRecord) -> Result<(), VaultError> {
        let bytes = encode(record)?;
        append(&self.path, &bytes)
            .await
            .map_err(|_| VaultError::Filesystem {
                message: format!(
                    "Could not save a keeper audit record to {}. Check that it is a writable, \
                 owner-only regular file with complete records, then retry.",
                    self.path.display()
                ),
                path: self.path.display().to_string(),
                permission: "append".into(),
                code: None,
            })
    }
}

/// Stable names for the current JSON Lines schema. The allowlist limits the
/// output to keeper metadata, independently of debug or error formatting.
fn encode(record: &AuditRecord) -> Result<Vec<u8>, VaultError> {
    use vaultkeeper_keeper::{Decision, Outcome};

    let unsupported = || {
        VaultError::Other(
            "Could not record this keeper use because its audit event is unsupported. Update \
         the native CLI and retry."
                .into(),
        )
    };
    let hex = |bytes: &[u8]| -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(out, "{byte:02x}").expect("writing to a String cannot fail");
        }
        out
    };
    let decision = match record.decision {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        _ => return Err(unsupported()),
    };
    let outcome = match record.outcome {
        Outcome::Decision => "decision",
        Outcome::Released => "released",
        Outcome::BackendFailed => "backend-failed",
        Outcome::Voided => "voided",
        _ => return Err(unsupported()),
    };
    let evidence = record.evidence.as_ref().map(|evidence| {
        serde_json::json!({
            "mechanism": evidence.mechanism,
            "at": evidence.at,
            "vouchedBy": match evidence.vouched_by {
                vaultkeeper_core::backend::VouchingParty::Vaultkeeper => "vaultkeeper",
            },
            "perApprovalAction": evidence.per_approval_action(),
        })
    });
    let mut fields = serde_json::json!({
        "schemaVersion": 1,
        "requestDigest": hex(record.request_digest.as_bytes()),
        "decision": decision,
        "reason": record.reason.as_str(),
        "outcome": outcome,
        "policyHash": record.policy_hash.as_ref().map(|value| hex(value)),
        "assetVersion": record.version,
        "evidence": evidence,
    });
    if let Some(attempt_id) = record.attempt_id.as_ref() {
        fields["attemptId"] = serde_json::Value::String(hex(attempt_id));
    }
    let mut line = serde_json::to_vec(&fields).map_err(|_| unsupported())?;
    line.push(b'\n');
    Ok(line)
}

/// A single advisory lock serializes appends across launches. If an interrupted
/// append leaves an incomplete tail, later calls refuse it instead of extending
/// it into a line no reader can interpret.
async fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::fs::TryLockError;
    use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
    use std::time::Duration;
    use tokio::time::{Instant, sleep};

    let mut file = open_private_append(path)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(TryLockError::Error(error)) => return Err(error),
            Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                return Err(ErrorKind::TimedOut.into());
            }
            Err(TryLockError::WouldBlock) => sleep(Duration::from_millis(10)).await,
        }
    }
    if file.metadata()?.len() != 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut tail = [0];
        file.read_exact(&mut tail)?;
        if tail != *b"\n" {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    // Windows needs generic write access to flush the file. The lock orders
    // the seek and write there, while Unix also enforces append at open time.
    file.seek(SeekFrom::End(0))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    // The first record must survive loss of the newly published directory entry.
    #[cfg(unix)]
    sync_audit_directory(path, &file)?;
    Ok(())
}

/// Persist the published name without requiring permission to list its parent.
/// Linux cannot fsync an O_PATH directory descriptor, so sync the containing
/// filesystem through the audit file instead. Other Unix hosts sync the
/// searchable directory descriptor used by the publication lock.
#[cfg(unix)]
fn sync_audit_directory(path: &Path, file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        let _ = path;
        // SAFETY: file owns a live descriptor on the filesystem to be synced.
        if unsafe { libc::syncfs(file.as_raw_fd()) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = file;
        crate::publication_lock::open_searchable_directory(
            path.parent()
                .expect("audit file is inside the config directory"),
        )?
        .sync_all()
    }
}

/// Open without following links and validate permissions on the handle that
/// receives records. New files use the same private publication as key files.
#[cfg(unix)]
fn open_private_append(path: &Path) -> std::io::Result<std::fs::File> {
    use std::fs::OpenOptions;
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let open = || {
        OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
    };
    let file = match open() {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            crate::host::publish_empty_private_file(path).map_err(std::io::Error::other)?;
            open()?
        }
        result => result?,
    };
    let mut metadata = file.metadata()?;
    // SAFETY: geteuid has no inputs or preconditions.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o677 != 0o600 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if metadata.nlink() > 1 {
        // Publication can briefly leave a second link to the new inode.
        // The publisher holds this lock until it has removed that link.
        let parent = path
            .parent()
            .expect("audit file is inside the config directory");
        let _publication = crate::publication_lock::PublicationLock::acquire(parent, |error| {
            VaultError::Other(error.to_string())
        })
        .map_err(std::io::Error::other)?;
        metadata = file.metadata()?;
    }
    if metadata.nlink() != 1 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "macos")]
    require_no_extended_acl(&file)?;
    Ok(file)
}

/// macOS extended ACLs can grant access beyond the mode bits. Reject existing
/// ACL entries on the open file, including ones added after its publication.
#[cfg(target_os = "macos")]
fn require_no_extended_acl(file: &std::fs::File) -> std::io::Result<()> {
    use std::ffi::c_void;
    use std::io::{Error, ErrorKind};
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn acl_get_fd(fd: libc::c_int) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, id: libc::c_int, entry: *mut *mut c_void)
        -> libc::c_int;
        fn acl_free(acl: *mut c_void) -> libc::c_int;
    }
    // SAFETY: the descriptor is live and remains owned by file. The returned
    // ACL belongs to this call and is freed once after inspecting its entries.
    let acl = unsafe { acl_get_fd(file.as_raw_fd()) };
    if acl.is_null() {
        let error = Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(error)
        };
    }
    let mut entry = std::ptr::null_mut();
    // SAFETY: acl is the live object above and entry is an output pointer.
    let result = unsafe { acl_get_entry(acl, 0, &mut entry) };
    let status = Error::last_os_error();
    // SAFETY: this pointer is returned by acl_get_fd and is no longer needed.
    unsafe { acl_free(acl) };
    if result == 0 {
        Err(ErrorKind::PermissionDenied.into())
    } else if status.raw_os_error() == Some(libc::ENOENT) {
        Ok(())
    } else {
        Err(status)
    }
}

/// Refuse authority if this host cannot enforce owner-only append storage.
#[cfg(not(any(unix, windows)))]
fn open_private_append(_: &Path) -> std::io::Result<std::fs::File> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultkeeper_keeper::{
        Decision, Operation, Outcome, ReadRequest, Reason, RequestDigest, Sink,
    };

    /// A new audit file uses an explicit private DACL. A preexisting file
    /// with ordinary inherited permissions must never receive a record.
    #[cfg(windows)]
    #[tokio::test]
    async fn only_owner_only_windows_files_receive_records() {
        let dir = tempfile::tempdir().unwrap();
        let audit = NativeAudit::new(dir.path());
        let request = ReadRequest::new(
            "test".into(),
            "test".into(),
            Operation::Reveal,
            Sink::TrustedEmbedder,
        );
        let record = AuditRecord::new(
            RequestDigest::for_request(&request),
            Decision::Allow,
            Reason::Allowed,
            Outcome::Decision,
        );
        audit.record(&record).await.unwrap();
        let first = std::fs::read(&audit.path).unwrap();
        audit.record(&record).await.unwrap();
        assert_eq!(std::fs::read(&audit.path).unwrap(), first.repeat(2));
        std::fs::remove_file(&audit.path).unwrap();
        std::fs::write(&audit.path, b"initial\n").unwrap();
        assert!(audit.record(&record).await.is_err());
        assert_eq!(std::fs::read(&audit.path).unwrap(), b"initial\n");
    }

    /// Audit publication and subsequent appends require search, not listing.
    #[cfg(unix)]
    #[tokio::test]
    async fn audit_appends_in_non_listable_config_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let audit = NativeAudit::new(dir.path());
        let request = ReadRequest::new(
            "test".into(),
            "test".into(),
            Operation::Reveal,
            Sink::TrustedEmbedder,
        );
        let record = AuditRecord::new(
            RequestDigest::for_request(&request),
            Decision::Allow,
            Reason::Allowed,
            Outcome::Decision,
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o300)).unwrap();
        let first = audit.record(&record).await;
        let second = audit.record(&record).await;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        first.unwrap();
        second.unwrap();
        let contents = std::fs::read(&audit.path).unwrap();
        assert_eq!(contents, encode(&record).unwrap().repeat(2));
    }
}
